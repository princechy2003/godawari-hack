FROM node:20-alpine
WORKDIR /app
COPY trustlens-server/package*.json ./
RUN npm ci --omit=dev
COPY trustlens-server/ .
EXPOSE 3000
CMD ["node", "server.js"]
