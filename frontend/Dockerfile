FROM docker.io/library/node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

# config.json (Keycloak realm and client) is mounted by the chart over the default.
# The official image: nginxinc/nginx-unprivileged stopped at 1.30.6 (October 2026) and missed nginx's own security releases.
FROM docker.io/library/nginx:1.30-alpine
# OS patches published since the base image was built (the image scan blocks fixable criticals). Then made unprivileged like the
# chart runs it (uid 101, read-only root, /tmp and /var/cache/nginx mounted): pid file in /tmp, no user switch.
# One worker: the frontend serves static files, and the image's "auto" counts the host's CPUs, not the pod's limit (a 1-CPU pod
# on a 16-core node started 16 workers). Never set NGINX_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE: any value turns the entrypoint's
# tuning on (it would rewrite this line from the CPUs it sees; with the chart's read-only root it cannot, and logs an error).
RUN apk upgrade --no-cache && sed -i -e 's,^pid .*,pid /tmp/nginx.pid;,' -e '/^user /d' -e 's,^worker_processes .*,worker_processes 1;,' /etc/nginx/nginx.conf
USER 101
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/dist /usr/share/nginx/html
