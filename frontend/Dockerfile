FROM node:20-alpine
# The npm bundled with node:20 (10.8.2) carries CRITICAL CVEs in its own
# tar and cross-spawn (Trivy, 2026-12-06). 11.21.3 is the newest npm that
# supports Node 20 and bundles fixed versions.
RUN npm install -g npm@11.21.3
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 5173
CMD ["npm", "run", "dev"]
