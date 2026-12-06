Put the prompt-injection model here (only if you enable INJECTION_GUARD):

    python guards.py fetch-model models/prompt-guard      # HF_TOKEN=... if the repo is gated

`Dockerfile.guard` bakes this folder into the image (air-gapped deployments); docker-compose also mounts it
at /models. Model files are git-ignored.
