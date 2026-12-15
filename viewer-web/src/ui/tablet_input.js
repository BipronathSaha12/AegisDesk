import {
  encodeInputKey,
  encodeInputMouseAbs,
  encodeInputMouseBtn,
  encodeInputMouseRel,
  encodeInputWheel,
} from "../protocol/wire.js";

// Maps browser KeyboardEvent.key / code to Windows Virtual Key codes (lower 16 bits).
function domKeyToVk(e) {
  if (e.keyCode && e.keyCode > 0) return e.keyCode;
  if (e.key.length === 1) return e.key.toUpperCase().charCodeAt(0);
  const map = {
    Enter: 0x0d,
    Backspace: 0x08,
    Tab: 0x09,
    Escape: 0x1b,
    ArrowLeft: 0x25,
    ArrowUp: 0x26,
    ArrowRight: 0x27,
    ArrowDown: 0x28,
    Control: 0x11,
    Alt: 0x12,
    Shift: 0x10,
    Meta: 0x5b,
    Delete: 0x2e,
  };
  return map[e.key] || 0;
}

export class InputController {
  constructor({ canvas, viewport, vkbdInput, sendEncrypted }) {
    this.canvas = canvas;
    this.viewport = viewport;
    this.vkbdInput = vkbdInput;
    this.sendEncrypted = sendEncrypted;
    this.viewOnly = false;
    this.trackpadMode = false;

    // Pinch-to-zoom state
    this.scale = 1;
    this.panX = 0;
    this.panY = 0;
    this.pointers = new Map();
    this.lastPinchDist = null;
    this.lastTouchSingle = null;
    this.touchMoved = false;

    this.bindEvents();
  }

  setViewOnly(v) {
    this.viewOnly = v;
  }

  setTrackpadMode(v) {
    this.trackpadMode = v;
  }

  resetZoom() {
    this.scale = 1;
    this.panX = 0;
    this.panY = 0;
    this.applyTransform();
  }

  applyTransform() {
    this.canvas.style.transform = `translate(${this.panX}px, ${this.panY}px) scale(${this.scale})`;
  }

  emit(frame) {
    if (this.viewOnly) return;
    this.sendEncrypted(frame);
  }

  bindEvents() {
    // Desktop Mouse
    this.canvas.addEventListener("mousemove", (e) => {
      if (e.pointerType === "touch") return;
      const rect = this.canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const nx = Math.max(0, Math.min(65535, Math.round(((e.clientX - rect.left) / rect.width) * 65535)));
      const ny = Math.max(0, Math.min(65535, Math.round(((e.clientY - rect.top) / rect.height) * 65535)));
      this.emit(encodeInputMouseAbs(nx, ny));
    });

    this.canvas.addEventListener("mousedown", (e) => {
      if (e.pointerType === "touch") return;
      const btn = e.button === 0 ? 1 : e.button === 1 ? 2 : 3;
      this.emit(encodeInputMouseBtn(btn, true));
    });

    this.canvas.addEventListener("mouseup", (e) => {
      if (e.pointerType === "touch") return;
      const btn = e.button === 0 ? 1 : e.button === 1 ? 2 : 3;
      this.emit(encodeInputMouseBtn(btn, false));
    });

    this.canvas.addEventListener("contextmenu", (e) => e.preventDefault());

    this.canvas.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        this.emit(encodeInputWheel(Math.round(-e.deltaX), Math.round(-e.deltaY)));
      },
      { passive: false }
    );

    // Desktop Keyboard
    window.addEventListener("keydown", (e) => {
      if (document.activeElement && document.activeElement.tagName === "INPUT" && document.activeElement !== this.vkbdInput) {
        return;
      }
      const vk = domKeyToVk(e);
      if (vk) {
        this.emit(encodeInputKey(vk, true, 0));
      }
    });

    window.addEventListener("keyup", (e) => {
      if (document.activeElement && document.activeElement.tagName === "INPUT" && document.activeElement !== this.vkbdInput) {
        return;
      }
      const vk = domKeyToVk(e);
      if (vk) {
        this.emit(encodeInputKey(vk, false, 0));
      }
    });

    // Mobile virtual keyboard input bridge
    this.vkbdInput.addEventListener("input", () => {
      const val = this.vkbdInput.value;
      for (const ch of val) {
        const vk = ch.toUpperCase().charCodeAt(0);
        this.emit(encodeInputKey(vk, true, 0));
        this.emit(encodeInputKey(vk, false, 0));
      }
      this.vkbdInput.value = "";
    });

    // Tablet Touch-to-Trackpad & Pinch-to-Zoom
    this.viewport.addEventListener("pointerdown", (e) => {
      if (e.pointerType !== "touch") return;
      this.pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (this.pointers.size === 1) {
        this.lastTouchSingle = { x: e.clientX, y: e.clientY };
        this.touchMoved = false;
      } else if (this.pointers.size === 2) {
        this.lastPinchDist = this.pinchDist();
      }
    });

    this.viewport.addEventListener("pointermove", (e) => {
      if (e.pointerType !== "touch" || !this.pointers.has(e.pointerId)) return;
      this.pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });

      if (this.pointers.size === 2) {
        const d = this.pinchDist();
        if (this.lastPinchDist) {
          const factor = d / this.lastPinchDist;
          this.scale = Math.max(1, Math.min(4, this.scale * factor));
          this.applyTransform();
        }
        this.lastPinchDist = d;
        return;
      }

      if (this.pointers.size === 1 && this.lastTouchSingle) {
        const dx = Math.round(e.clientX - this.lastTouchSingle.x);
        const dy = Math.round(e.clientY - this.lastTouchSingle.y);
        if (Math.abs(dx) > 1 || Math.abs(dy) > 1) {
          this.touchMoved = true;
          if (this.trackpadMode) {
            this.emit(encodeInputMouseRel(dx * 2, dy * 2));
          } else {
            const rect = this.canvas.getBoundingClientRect();
            if (rect.width && rect.height) {
              const nx = Math.max(0, Math.min(65535, Math.round(((e.clientX - rect.left) / rect.width) * 65535)));
              const ny = Math.max(0, Math.min(65535, Math.round(((e.clientY - rect.top) / rect.height) * 65535)));
              this.emit(encodeInputMouseAbs(nx, ny));
            }
          }
        }
        this.lastTouchSingle = { x: e.clientX, y: e.clientY };
      }
    });

    const onPointerUp = (e) => {
      if (e.pointerType !== "touch") return;
      if (this.pointers.size === 1 && !this.touchMoved) {
        // Tap = left click
        this.emit(encodeInputMouseBtn(1, true));
        this.emit(encodeInputMouseBtn(1, false));
      }
      this.pointers.delete(e.pointerId);
      if (this.pointers.size < 2) this.lastPinchDist = null;
      if (this.pointers.size === 0) this.lastTouchSingle = null;
    };
    this.viewport.addEventListener("pointerup", onPointerUp);
    this.viewport.addEventListener("pointercancel", onPointerUp);
  }

  pinchDist() {
    const pts = Array.from(this.pointers.values());
    if (pts.length < 2) return 0;
    return Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
  }
}
