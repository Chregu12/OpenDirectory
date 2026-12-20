FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --production
COPY --from=eventbus . /packages/grpc-event-bus/
RUN cd /packages/grpc-event-bus && npm install --omit=dev --ignore-scripts --no-audit --no-fund
COPY src/ ./src/
EXPOSE 3014
CMD ["node", "src/index.js"]
