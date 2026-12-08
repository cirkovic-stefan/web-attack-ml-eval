# Media

| File | Content |
|---|---|
| `WAF_paper_explainer_EN.mp4` | Animated explainer of the paper, English narration (≈20.5 MB) |

Credits: animation made with Claude; English voice by Kokoro TTS (Apache 2.0).

## Playing the video directly in the README

GitHub does not show a player for a video that is only a file in the repository. It shows one for a video uploaded
through the web editor, which turns into a `https://github.com/user-attachments/assets/…` link:

1. On GitHub open `README.md` → pencil icon (Edit).
2. Drag the `.mp4` file into the editor at the line `<!-- VIDEO-EMBED … -->`. GitHub uploads it and inserts a link.
3. Delete the `<!-- VIDEO-EMBED … -->` comment and commit. The README now shows a player.

Size limit for such uploads: **10 MB on a free account**, 100 MB with a paid plan. This video is ≈20.5 MB, so on a
free account it has to be compressed first, e.g.

```bash
ffmpeg -i WAF_paper_explainer_EN.mp4 -vf "scale=-2:720" -c:v libx264 -crf 30 -preset slow \
       -c:a aac -b:a 96k -movflags +faststart WAF_paper_explainer_EN_small.mp4
```

(raise `-crf` to make it smaller). After a local `git pull`, the README change made on GitHub is in this copy too.
