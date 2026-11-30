// Development Vite service: the supervisor holds stdin open for our lifetime.
process.stdin.resume()
process.stdin.once('end', () => process.exit(0))
