FROM node:latest
WORKDIR /usr/src/app
USER root
COPY app/package*.json ./
RUN npm install
COPY app/ .
EXPOSE 22 3000
CMD ["node", "server.js"]
