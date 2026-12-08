FROM node:18-alpine
WORKDIR /usr/src/app
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
USER appuser
COPY --chown=appuser:appgroup app/package*.json ./
RUN npm install
COPY --chown=appuser:appgroup app/ .
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD wget --no-verbose --tries=1 http://localhost:3000/ || exit 1
CMD ["node", "server.js"]
