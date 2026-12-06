# Node 26 "Lithium", Active LTS from 2026-10-28 (nodejs/Release schedule).
# Pinned by digest (26.14.0, npm 11.21.3); bump the digest by hand.
FROM node:26-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 5173
CMD ["npm", "run", "dev"]
