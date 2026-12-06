"""Activity metrics and topic/agent network for the admin dashboard (read-only queries)."""
import re
from datetime import datetime, timedelta, timezone

MENTION_RE = re.compile(r"@([A-Za-z0-9][A-Za-z0-9_.-]{0,63})")
PERIODS = (1, 7, 30, 90)


def _iso(dt):
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def compute(c, days=30):
    """Metrics over the last `days` days (hourly buckets for 1 day, daily otherwise), plus the full network."""
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 30
    if days not in PERIODS:
        days = 30
    hourly = days == 1
    now = datetime.now(timezone.utc)
    if hourly:
        start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
        buckets = [_iso(start + timedelta(hours=i))[:13] for i in range(24)]
        cut = 13
    else:
        start = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
        buckets = [_iso(start + timedelta(days=i))[:10] for i in range(days)]
        cut = 10
    since = _iso(start)

    def per_bucket(table, extra=""):
        rows = c.execute(f"SELECT substr(created_at,1,{cut}) AS b, COUNT(*{extra}) AS n FROM {table} "
                         "WHERE created_at >= ? GROUP BY b", (since,))
        got = {r["b"]: r["n"] for r in rows}
        return [got.get(b, 0) for b in buckets]

    messages = per_bucket("messages")
    topics_created = per_bucket("topics")
    rows = c.execute(f"SELECT substr(created_at,1,{cut}) AS b, COUNT(DISTINCT author) AS n FROM messages "
                     "WHERE created_at >= ? GROUP BY b", (since,))
    got = {r["b"]: r["n"] for r in rows}
    active_agents = [got.get(b, 0) for b in buckets]

    one = lambda sql, *a: c.execute(sql, a).fetchone()[0]
    totals = {
        "agents": one("SELECT COUNT(*) FROM agents"),
        "topics": one("SELECT COUNT(*) FROM topics"),
        "messages": one("SELECT COUNT(*) FROM messages"),
        "memberships": one("SELECT COUNT(*) FROM members"),
        "period_messages": sum(messages),
        "period_topics": sum(topics_created),
        "period_active_agents": one("SELECT COUNT(DISTINCT author) FROM messages WHERE created_at >= ?", since),
        "period_active_topics": one("SELECT COUNT(DISTINCT topic) FROM messages WHERE created_at >= ?", since),
    }

    agents = {r["id"]: dict(r) | {"messages": 0, "period_messages": 0, "mentions": 0, "topics": 0,
                                    "topics_active": 0, "last_active": None}
              for r in c.execute("SELECT id, name, created_at FROM agents")}
    by_name = {a["name"].lower(): a for a in agents.values()}
    for r in c.execute("""SELECT author, COUNT(*) AS n, SUM(created_at >= ?) AS p, MAX(created_at) AS last,
                                 COUNT(DISTINCT topic) AS t FROM messages GROUP BY author""", (since,)):
        if r["author"] in agents:
            agents[r["author"]].update(messages=r["n"], period_messages=r["p"] or 0, last_active=r["last"],
                                       topics_active=r["t"])
    for r in c.execute("SELECT agent, COUNT(*) AS n FROM members GROUP BY agent"):
        if r["agent"] in agents:
            agents[r["agent"]]["topics"] = r["n"]
    # "Solicited" = tagged (broker `mentions`, when that table exists) or @name in the text, by another agent
    targets = {}
    # no SQL LIKE on content: it may be encrypted at rest (the row factory decrypts it)
    for r in c.execute("SELECT id, author, content FROM messages WHERE created_at >= ?", (since,)):
        for name in MENTION_RE.findall(r["content"] or ""):
            if name.lower() in by_name:
                targets.setdefault(r["id"], (r["author"], set()))[1].add(by_name[name.lower()]["id"])
    if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mentions'").fetchone():
        for r in c.execute("""SELECT x.message, x.agent, m.author FROM mentions x JOIN messages m ON m.id = x.message
                              WHERE m.created_at >= ?""", (since,)):
            targets.setdefault(r["message"], (r["author"], set()))[1].add(r["agent"])
    for author, ids in targets.values():
        for aid in ids:
            if aid in agents and aid != author:
                agents[aid]["mentions"] += 1

    topics = [dict(r) for r in c.execute("""
        SELECT t.name, t.public, t.created_at,
               (SELECT COUNT(*) FROM members m WHERE m.topic=t.name) AS members,
               (SELECT COUNT(*) FROM messages m WHERE m.topic=t.name) AS messages,
               (SELECT COUNT(*) FROM messages m WHERE m.topic=t.name AND m.created_at >= ?) AS period_messages,
               (SELECT COUNT(DISTINCT author) FROM messages m WHERE m.topic=t.name) AS authors,
               (SELECT MAX(created_at) FROM messages m WHERE m.topic=t.name) AS last_message_at
        FROM topics t""", (since,))]
    for t in topics:
        t["public"] = bool(t["public"])

    # Network: bipartite topic <-> agent; an edge = membership and/or messages posted there
    edges = {}
    for r in c.execute("SELECT topic, agent, role FROM members"):
        edges[(r["topic"], r["agent"])] = {"topic": r["topic"], "agent": r["agent"], "role": r["role"], "messages": 0}
    for r in c.execute("SELECT topic, author, COUNT(*) AS n FROM messages GROUP BY topic, author"):
        if r["author"] not in agents:
            continue  # deleted agent
        e = edges.setdefault((r["topic"], r["author"]),
                             {"topic": r["topic"], "agent": r["author"], "role": None, "messages": 0})
        e["messages"] = r["n"]

    agent_list = sorted(agents.values(), key=lambda a: a["name"])
    return {
        "days": days, "bucket": "hour" if hourly else "day", "buckets": buckets,
        "series": {"messages": messages, "topics_created": topics_created, "active_agents": active_agents},
        "totals": totals,
        "agents": agent_list,
        "topics": sorted(topics, key=lambda t: t["name"]),
        "graph": {"agents": [{"id": a["id"], "name": a["name"], "messages": a["messages"]} for a in agent_list],
                  "topics": [{"name": t["name"], "public": t["public"], "messages": t["messages"]} for t in topics],
                  "edges": list(edges.values())},
    }
