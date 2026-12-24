# Media

| File | Content |
|---|---|
| `WAF_paper_explainer_voice_EN.mp4` | Animated explainer of the paper, English narration (≈20.6 MB, 1080p, 5:32) |

Credits: animation made with Claude; English voice by Kokoro TTS (Apache 2.0).

## Playing the video directly in the README

GitHub does not show a player for a video that is only a file in the repository. It shows one for a video uploaded
through the web editor, which turns into a `https://github.com/user-attachments/assets/…` link:

1. On GitHub open `README.md` → pencil icon (Edit).
2. Delete the old `https://github.com/user-attachments/assets/…` line in the *Video* section and drag the
   compressed `.mp4` file to that spot. GitHub uploads it and inserts the new link.
3. Commit. The README now shows a player.

Size limit for such uploads: **10 MB on a free account**, 100 MB with a paid plan. This video is ≈20.6 MB, so on a
free account it has to be compressed first (the `*_small.mp4` copy is ignored by git), e.g.

```bash
ffmpeg -i WAF_paper_explainer_voice_EN.mp4 -vf scale=1280:-2 -c:v libx264 -preset slow -b:v 135k -pass 1 -an -f mp4 /dev/null
ffmpeg -i WAF_paper_explainer_voice_EN.mp4 -vf scale=1280:-2 -c:v libx264 -preset slow -b:v 135k -pass 2 \
       -c:a aac -b:a 64k -movflags +faststart WAF_paper_explainer_voice_EN_small.mp4
```

(two-pass at a fixed bitrate keeps the 5.5-minute video at about 8.5 MB). After a local `git pull`, the README change made on GitHub is in this copy too.
