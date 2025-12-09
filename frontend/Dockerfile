# Use Node.js 18 on Alpine Linux (Lightweight)
FROM node:22-slim

# Set the working directory inside the container
WORKDIR /app

# Copy dependency definitions first (Better Docker caching)
COPY package*.json ./

# Install dependencies
RUN npm install

# Copy the rest of your app code
COPY . .

# Expose the standard Vite port
EXPOSE 5173

# Start the dev server
# "--host" is CRITICAL: it allows the container to be accessible from outside
CMD ["npm", "run", "dev", "--", "--host"]