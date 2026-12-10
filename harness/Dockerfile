# Render free-tier simulation image.
# Limits are applied by `docker run`, not here: --cpus=0.1 --memory=512m
FROM node:24-alpine
WORKDIR /app
# No dependencies to install: the whole stack is Node built-ins.
CMD ["node", "harness/suite.js"]
