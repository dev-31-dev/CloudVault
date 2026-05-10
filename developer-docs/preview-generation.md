# Preview Generation

## Purpose
CloudVault provides visual previews (thumbnails, video strips, dynamic hover previews) for encrypted media files without compromising security.

## Involved Files
- `app/services/previews.py`
- `app/routers/files.py` (Serving cache)

## How It Works

Because all files are encrypted, standard thumbnail generation services (which expect plaintext) will fail. CloudVault must temporarily decrypt enough of the file to generate the preview, process it, and then re-encrypt the preview itself.

### Dynamic Video Previews
For videos, instead of a static image, the system generates an animated experience:
1. When a video is uploaded, a background task or synchronous hook calls `ffmpeg`.
2. The server streams the decrypted video data (using the chunked streaming logic) directly into `ffmpeg` via standard input (or temporary named pipes).
3. `ffmpeg` extracts 8-9 frames at evenly spaced intervals throughout the video.
4. These frames are stitched horizontally into a single "strip" image (`_strip.jpg`).
5. This strip is encrypted and saved to the local cache (and optionally B2).
6. In the frontend dashboard, CSS/JS spritesheet techniques are used to shift the `background-position` of the strip when the user hovers over the video card, creating a dynamic sliding preview.

### Caching Layer
Previews are heavily accessed. To prevent constant decryption:
- Previews are stored locally in `local_data/cache`.
- They are stored *encrypted* using a hardcoded or system-level derivation key (e.g., `derive_key("cache", "vault")`).
- When requested via the `/cache/{filename}` endpoint, the server reads the cached `.e` file, decrypts it in memory, and serves it with long-lived `Cache-Control` headers.

## Potential Pitfalls
- **FFmpeg Dependencies**: The server environment MUST have `ffmpeg` installed and accessible in the system PATH.
- **CPU Spikes**: Generating previews for massive 4K videos can cause CPU and memory spikes. It is critical to limit the `-vframes` and resolution (e.g., `-vf scale=320:-1`) in the FFmpeg command.
