FROM node:18-alpine
WORKDIR /usr/src/app
USER root
COPY app/package*.json ./
RUN npm install
COPY app/ .
EXPOSE 3000
USER node
HEALTHCHECK --interval=30s --timeout=3s CMD wget --no-verbose --tries=1 http://localhost:3000/ || exit 1
CMD ["node", "server.js"]
