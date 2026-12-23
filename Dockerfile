FROM node:20-alpine
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
ENV PORT=8787
EXPOSE 8787
USER node
CMD ["node", "server.js"]
