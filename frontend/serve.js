import { createServer } from 'vite';

async function start() {
  const server = await createServer({
    configFile: './vite.config.ts',
    server: {
      port: 5173,
      host: '127.0.0.1',
    },
  });
  await server.listen();
  server.printUrls();

  // Keep event loop active indefinitely
  setInterval(() => {}, 1000 * 60 * 60);
}

start().catch((err) => {
  console.error('Error starting Vite server:', err);
  process.exit(1);
});
