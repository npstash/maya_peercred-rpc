# Releases

## 0.0.2 — 2026-12-28 — f27f36cecaba

### Functional changes
- The project has the new name maya_peercred-rpc. The wheel is `maya-peercred-rpc`, and the package is `maya_peercred_rpc`.
- The server accepts a caller only if a trusted GitHub repository signed its image. `ServerConfig` needs an `ImageTrust`.
- The grants files name the repository with the key `image.repository`. The grants folder holds the file `image-signature.json`.

## 0.0.1 — 2026-12-10 — c88fa46348b0

### Functional changes
- The wheel `peercred-rpc` gives a server library for JSON-RPC 2.0 over a Unix socket.
- The server identifies each caller from the peer credentials and the Docker container.
- A daemon registers request methods and stream methods.
- The server checks the grants file of the caller for each request.
- The public `PathGuard` checks host paths, their parent folders and the container mounts.
- The server writes one audit line for each request.
- `protect_process()` stops core dumps and keeps the memory out of swap.
