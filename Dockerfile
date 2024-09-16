FROM node:18-alpine

# Install Yarn
RUN apk add --no-cache yarn

WORKDIR /app

# Copy package.json and yarn.lock (if available)
COPY package.json yarn.lock* ./

# Install dependencies
RUN yarn install --frozen-lockfile

# Copy the rest of your app's source code
COPY . .

# Build your app
RUN yarn build

# Start the app
CMD ["yarn", "start"]
