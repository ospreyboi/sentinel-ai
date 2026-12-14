FROM mcr.microsoft.com/devcontainers/python:1-3.12-bookworm
# The base image ships a Yarn apt source with an expired signing key, which makes
# `apt-get update` (and therefore the docker-in-docker feature) fail. We don't use Yarn.
RUN grep -rl yarnpkg /etc/apt/sources.list.d/ | xargs -r rm -f
