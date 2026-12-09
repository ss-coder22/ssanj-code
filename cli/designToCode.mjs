// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Design-to-Code Visual Input Engine for SSANJ Code v3.2
// Loads PNG/JPEG/WebP UI mockups safely (magic-byte verified, size-capped) and constructs
// multimodal vision payloads paired with live /browser CDP rendered DOM screenshots.

import fs from "node:fs";
import path from "node:path";

const MAX_IMAGE_BYTES = 8 * 1024 * 1024; // 8 MB hard cap

/**
 * Verifies real image magic bytes (PNG, JPEG, WebP) so arbitrary non-image files cannot be exfiltrated.
 */
export function detectImageMimeFromBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  // WebP: RIFF....WEBP
  if (
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

/**
 * Safely loads a local screenshot or UI mockup as a base64 data URL with magic-byte & size validation.
 */
export function loadImageAsDataUrl(imagePath, baseDir = process.cwd()) {
  const raw = String(imagePath || "").trim().replace(/^["']|["']$/g, "");
  if (!raw || raw.includes("\0")) {
    throw new Error("Invalid image path.");
  }
  const abs = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(baseDir, raw);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
    throw new Error(`Image file not found: ${raw}`);
  }
  const stat = fs.statSync(abs);
  if (stat.size > MAX_IMAGE_BYTES) {
    throw new Error(`Image exceeds 8 MB limit (${Math.round(stat.size / 1024)} KB).`);
  }
  const buf = fs.readFileSync(abs);
  const mimeType = detectImageMimeFromBuffer(buf);
  if (!mimeType) {
    throw new Error("Unsupported or invalid image format (only PNG, JPEG, and WebP are allowed).");
  }
  return {
    path: abs,
    fileName: path.basename(abs),
    mimeType,
    bytes: stat.size,
    dataUrl: `data:${mimeType};base64,${buf.toString("base64")}`,
  };
}

/**
 * Builds an OpenAI/OpenRouter/Gemini-compatible multimodal message array comparing
 * a target UI mockup image against an optional live rendered DOM screenshot.
 */
export function buildDesignToCodeMessage({ mockupImage, renderedImage = null, targetUrl = "", instruction = "" }) {
  const parts = [
    {
      type: "text",
      text: [
        `Design-to-Code Visual Implementation Task:`,
        instruction || "Implement the UI shown in the reference mockup with exact layout, typography, spacing, and color hierarchy.",
        targetUrl ? `Live Preview URL: ${targetUrl}` : "",
        renderedImage
          ? "Image 1 is the TARGET mockup. Image 2 is the CURRENT live rendered DOM screenshot. Identify every visual discrepancy and patch the source files in the shadow worktree until they match."
          : "Inspect the attached target mockup image and generate clean, responsive production code in the active shadow worktree.",
      ]
        .filter(Boolean)
        .join("\n"),
    },
    {
      type: "image_url",
      image_url: { url: mockupImage.dataUrl, detail: "high" },
    },
  ];

  if (renderedImage?.dataUrl) {
    parts.push({
      type: "image_url",
      image_url: { url: renderedImage.dataUrl, detail: "high" },
    });
  }

  return { role: "user", content: parts };
}
