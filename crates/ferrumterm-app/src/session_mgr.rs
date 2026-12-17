use anyhow::Result;
use core_types::{
    AuthKind, CredentialInput, CredentialMeta, LocalShellProfile, MacroDef, MacroStep,
    ProtocolKind, RemoteFileEntry, RemoteSystemMetrics, SessionConfig,
    SessionOptions, SessionStatus, TunnelRule, TunnelRuntimeStatus, VaultStatus,
};
use eframe::egui;
use eframe::glow::{self, HasContext};
use net_tools::{
    BuiltinHttpServer, DaemonStatus, GeneratedKeyPair, PortScanResult, X11ServerStatus,
    X11SidecarManager,
};
use proto_fdp::{
    merge_video_dirty_rects, newest_video_only, CursorUpdate, DisplayInfo, FdpClientEvent,
    FdpConnectConfig, FdpFrame, FdpInputCmd, FdpSessionHandle, FdpTileRect, FdpTransport,
    QualityHint, ServerHello, ServerStats, VideoDirtyRect,
};
use proto_legacy::{GfxRectUpdate, SerialSessionHandle, TelnetSessionHandle, VncInputCmd, VncSessionHandle};
use proto_pty::{discover_local_shells, PtySessionHandle};
use proto_rdp::{RdpInputCmd, RdpSessionHandle};
use proto_ssh::{SshConnectTarget, SshSessionHandle, SshTunnelHandle};
use std::collections::{HashMap, HashSet};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering},
    mpsc as std_mpsc, Arc, Mutex,
};
use std::time::{Duration, Instant};
use terminal_pipeline::TerminalPipeline;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc as tokio_mpsc, RwLock};
use uuid::Uuid;
use vault_store::VaultStore;

pub enum SessionBackend {
    Connecting,
    Pty(Arc<Mutex<PtySessionHandle>>),
    Ssh(Arc<RwLock<SshSessionHandle>>),
    Telnet(Arc<TelnetSessionHandle>),
    Serial(Arc<SerialSessionHandle>),
    RdpNative,
    RdpIron(Arc<RdpSessionHandle>),
    FerrumDesk(Arc<FdpSessionHandle>),
    Vnc(Arc<VncSessionHandle>),
}

pub struct GraphicalFramebuffer {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
    pub dirty: bool,
    /// True when the entire framebuffer must be uploaded (first frame or geometry change).
    pub full_dirty: bool,
    /// Union bounding box `(x0, y0, x1, y1)` of modified pixels since the last GPU upload.
    pub dirty_rect: Option<(usize, usize, usize, usize)>,
    pub texture: Option<egui::TextureHandle>,
    /// Decoded video frame waiting for its GPU upload.
    pub pending_video: Option<PendingVideoFrame>,
    /// Whether the video texture, rather than the tile framebuffer, is what is on screen.
    pub show_video: bool,
    /// Double-buffered native GL video textures (ping-ponged so an upload never writes into the
    /// texture the GPU/DWM is still sampling for the previous frame).
    pub video_slots: [Option<VideoSlot>; 2],
    pub active_video_slot: usize,
}

/// One texture slot inside a tab's double-buffered native video presenter, tracking which pixel
/// regions still need to be uploaded into this specific GL texture before it can be shown.
pub struct VideoSlot {
    pub texture: VideoTexture,
    dirty: SlotDirty,
}

/// Per-texture dirty tracking: keeps up to 4 disjoint rectangles so two small distant updates
/// (e.g. top-left cursor + bottom-right clock) never inflate into a full 4K upload.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SlotDirty {
    Clean,
    Rects(Vec<VideoDirtyRect>),
    Full,
}

impl SlotDirty {
    fn mark(&mut self, incoming: Option<VideoDirtyRect>) {
        let Some(rect) = incoming else {
            *self = Self::Full;
            return;
        };
        if rect.width == 0 || rect.height == 0 {
            return;
        }
        match self {
            Self::Full => {}
            Self::Clean => *self = Self::Rects(vec![rect]),
            Self::Rects(list) => {
                // Merge into any overlapping/adjacent rect; collapse if more than 4 disjoint rects.
                let mut merged = rect;
                let mut i = 0;
                while i < list.len() {
                    if rects_overlap_or_touch(list[i], merged) {
                        merged = merged.union(list.swap_remove(i));
                    } else {
                        i += 1;
                    }
                }
                if list.len() < 4 {
                    list.push(merged);
                } else {
                    for r in list.drain(..) {
                        merged = merged.union(r);
                    }
                    list.push(merged);
                }
            }
        }
    }

    fn upload_rects(&self, frame_w: u16, frame_h: u16) -> Vec<VideoDirtyRect> {
        let total = usize::from(frame_w) * usize::from(frame_h);
        if total == 0 {
            return Vec::new();
        }
        match self {
            Self::Clean => Vec::new(),
            Self::Full => vec![VideoDirtyRect::full(frame_w, frame_h)],
            Self::Rects(list) => {
                let area: usize = list.iter().map(|r| r.area()).sum();
                if area * 4 >= total * 3 {
                    vec![VideoDirtyRect::full(frame_w, frame_h)]
                } else {
                    list.clone()
                }
            }
        }
    }
}

#[inline]
fn rects_overlap_or_touch(a: VideoDirtyRect, b: VideoDirtyRect) -> bool {
    let ax1 = a.x.saturating_add(a.width);
    let ay1 = a.y.saturating_add(a.height);
    let bx1 = b.x.saturating_add(b.width);
    let by1 = b.y.saturating_add(b.height);
    a.x <= bx1 && b.x <= ax1 && a.y <= by1 && b.y <= ay1
}

/// A decoded whole frame and its size, together until the upload consumes both.
pub struct PendingVideoFrame {
    pub width: u16,
    pub height: u16,
    /// Borrowed from the reader's frame pool; dropping it returns the buffer.
    pub frame: FdpFrame,
    /// Tight region changed since the previous emitted frame, or `None` for a full upload.
    pub dirty_rect: Option<VideoDirtyRect>,
}

/// A GL texture egui can paint but does not manage: frames are uploaded to it straight from the
/// decoder's buffer.
///
/// Routing a whole frame through egui's `ColorImage` costs the UI thread a fresh 31 MiB
/// allocation, about 8 ms of page faults and conversion at 4K, on top of the upload; this way
/// only the upload is left.
pub struct VideoTexture {
    id: egui::TextureId,
    native: glow::Texture,
    /// Allocated size. A frame is uploaded to the top-left corner and sampled with a matching
    /// UV rect, so a smaller frame fits without reallocating.
    width: u16,
    height: u16,
    pool: Arc<Mutex<Vec<IdleVideoTexture>>>,
}

#[derive(Clone, Copy)]
struct IdleVideoTexture {
    id: egui::TextureId,
    native: glow::Texture,
    width: u16,
    height: u16,
}

/// Native video textures of closed tabs, kept for the next one. egui_glow only frees a
/// registered native texture when the application exits, so without this every closed video tab
/// would keep its texture (33 MiB of GPU memory at 4K) until then.
#[derive(Clone, Default)]
pub struct VideoTexturePool(Arc<Mutex<Vec<IdleVideoTexture>>>);

impl VideoTexturePool {
    /// A texture that holds a `width`×`height` frame: the smallest idle one that fits, or a new
    /// one made by `register`, which hands it to egui and returns both of its handles.
    pub fn acquire(
        &self,
        width: u16,
        height: u16,
        register: &mut dyn FnMut(u16, u16) -> Option<(egui::TextureId, glow::Texture)>,
    ) -> Option<VideoTexture> {
        let idle = {
            let mut idle = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let best = idle
                .iter()
                .enumerate()
                .filter(|(_, tex)| tex.width >= width && tex.height >= height)
                .min_by_key(|(_, tex)| u32::from(tex.width) * u32::from(tex.height))
                .map(|(index, _)| index);
            // Only the chosen one leaves the pool; the rest stay available for smaller frames.
            best.map(|index| idle.swap_remove(index))
        };
        let (id, native, width, height) = match idle {
            Some(tex) => (tex.id, tex.native, tex.width, tex.height),
            None => {
                let (id, native) = register(width, height)?;
                (id, native, width, height)
            }
        };
        Some(VideoTexture {
            id,
            native,
            width,
            height,
            pool: Arc::clone(&self.0),
        })
    }
}

impl VideoTexture {
    /// The id to paint the texture under.
    pub fn id(&self) -> egui::TextureId {
        self.id
    }

    /// Whether a `width`×`height` frame fits without reallocating.
    pub fn fits(&self, width: u16, height: u16) -> bool {
        width <= self.width && height <= self.height
    }

    /// Texture coordinates of the `width`×`height` frame in the top-left corner.
    pub fn uv_rect(&self, width: u16, height: u16) -> egui::Rect {
        let u = f32::from(width) / f32::from(self.width.max(1));
        let v = f32::from(height) / f32::from(self.height.max(1));
        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(u, v))
    }
}

impl Drop for VideoTexture {
    fn drop(&mut self) {
        // A poisoned lock only means another thread panicked while recycling; these are still
        // valid texture handles, so hand them back rather than leak them.
        self.pool
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(IdleVideoTexture {
                id: self.id,
                native: self.native,
                width: self.width,
                height: self.height,
            });
    }
}

/// Create a `width`×`height` RGBA texture laid out like the ones egui_glow makes for
/// `ColorImage`s: RGBA8 (the renderer treats textures as sRGB-unaware), linear filtering,
/// no mipmaps, clamped. `None` when the driver refuses it.
pub fn create_video_texture(
    gl: &glow::Context,
    width: u16,
    height: u16,
) -> Option<glow::Texture> {
    // SAFETY: every call targets the texture created two lines above, and the binding that was
    // in effect is restored before returning.
    unsafe {
        let native = gl.create_texture().ok()?;
        let previous = bound_texture_2d(gl);
        gl.bind_texture(glow::TEXTURE_2D, Some(native));
        for (parameter, value) in [
            (glow::TEXTURE_MAG_FILTER, glow::LINEAR),
            (glow::TEXTURE_MIN_FILTER, glow::LINEAR),
            (glow::TEXTURE_WRAP_S, glow::CLAMP_TO_EDGE),
            (glow::TEXTURE_WRAP_T, glow::CLAMP_TO_EDGE),
        ] {
            gl.tex_parameter_i32(glow::TEXTURE_2D, parameter, value as i32);
        }
        gl.tex_image_2d(
            glow::TEXTURE_2D,
            0,
            glow::RGBA8 as i32,
            i32::from(width),
            i32::from(height),
            0,
            glow::RGBA,
            glow::UNSIGNED_BYTE,
            glow::PixelUnpackData::Slice(None),
        );
        gl.bind_texture(glow::TEXTURE_2D, previous);
        Some(native)
    }
}

/// The 2D texture bound on the active unit, to restore after an upload.
fn bound_texture_2d(gl: &glow::Context) -> Option<glow::Texture> {
    // SAFETY: a plain state query, valid in any context state.
    let bound = unsafe { gl.get_parameter_i32(glow::TEXTURE_BINDING_2D) };
    std::num::NonZeroU32::new(u32::try_from(bound).unwrap_or(0)).map(glow::NativeTexture)
}

/// The `PIXEL_UNPACK_BUFFER` currently bound, to restore after a PBO upload.
fn bound_pixel_unpack_buffer(gl: &glow::Context) -> Option<glow::Buffer> {
    // SAFETY: a plain state query, valid on OpenGL 2.1+ / ES 3.0+.
    let bound = unsafe { gl.get_parameter_i32(glow::PIXEL_UNPACK_BUFFER_BINDING) };
    std::num::NonZeroU32::new(u32::try_from(bound).unwrap_or(0)).map(glow::NativeBuffer)
}

/// Async OpenGL Pixel Unpack Buffer (PBO) streaming uploader with reusable sub-rect packing
/// scratch. Uses `GL_STREAM_DRAW` buffer orphaning (`glBufferData(NULL)`) so uploading into a
/// texture never stalls the NVIDIA OpenGL pipeline or forces synchronous driver staging copies.
#[derive(Default)]
pub struct VideoUploader {
    pbos: Option<[glow::Buffer; 2]>,
    probed: bool,
    next: usize,
    scratch: Vec<u8>,
}

impl VideoUploader {
    fn ensure_pbos(&mut self, gl: &glow::Context) {
        if self.probed {
            return;
        }
        self.probed = true;
        let ver = gl.version();
        let supports_pbo = if ver.is_embedded {
            ver.major >= 3
        } else {
            ver.major > 2 || (ver.major == 2 && ver.minor >= 1)
        };
        if !supports_pbo {
            return;
        }
        // SAFETY: `gl` is the current OpenGL 2.1+/ES 3.0+ context.
        unsafe {
            if let (Ok(b0), Ok(b1)) = (gl.create_buffer(), gl.create_buffer()) {
                self.pbos = Some([b0, b1]);
            }
        }
    }

    /// Upload a sub-rectangle `rect` out of `pixels` (`frame_w`×`frame_h` RGBA8) into `texture`.
    /// Restores both `TEXTURE_BINDING_2D` and `PIXEL_UNPACK_BUFFER_BINDING` before returning.
    pub fn upload_subrect(
        &mut self,
        gl: &glow::Context,
        texture: glow::Texture,
        frame_w: u16,
        frame_h: u16,
        pixels: &[u8],
        rect: VideoDirtyRect,
    ) {
        let fw = usize::from(frame_w);
        let fh = usize::from(frame_h);
        if fw == 0 || fh == 0 || pixels.len() != fw * fh * 4 {
            return;
        }
        let rx = usize::from(rect.x).min(fw);
        let ry = usize::from(rect.y).min(fh);
        let rw = usize::from(rect.width).min(fw - rx);
        let rh = usize::from(rect.height).min(fh - ry);
        if rw == 0 || rh == 0 {
            return;
        }

        self.ensure_pbos(gl);
        let pbo_slot = self.pbos.map(|pbos| {
            let pbo = pbos[self.next];
            self.next = (self.next + 1) % pbos.len();
            pbo
        });

        let stride = fw * 4;
        let data: &[u8] = if rx == 0 && rw == fw {
            // Contiguous full-width band: zero CPU copy!
            &pixels[ry * stride..(ry + rh) * stride]
        } else {
            let row_bytes = rw * 4;
            let total_bytes = row_bytes * rh;
            self.scratch.resize(total_bytes, 0);
            for row in 0..rh {
                let src_off = (ry + row) * stride + rx * 4;
                let dst_off = row * row_bytes;
                self.scratch[dst_off..dst_off + row_bytes]
                    .copy_from_slice(&pixels[src_off..src_off + row_bytes]);
            }
            &self.scratch[..total_bytes]
        };

        // SAFETY: `texture` is a live 2D texture and all modified bindings are restored.
        unsafe {
            let prev_tex = bound_texture_2d(gl);
            gl.bind_texture(glow::TEXTURE_2D, Some(texture));
            if let Some(pbo) = pbo_slot {
                let prev_pbo = bound_pixel_unpack_buffer(gl);
                gl.bind_buffer(glow::PIXEL_UNPACK_BUFFER, Some(pbo));
                if let Ok(byte_len) = i32::try_from(data.len()) {
                    // Orphan previous storage before writing so the driver hands us a fresh
                    // async DMA staging buffer without stalling on the previous frame.
                    gl.buffer_data_size(glow::PIXEL_UNPACK_BUFFER, byte_len, glow::STREAM_DRAW);
                    gl.buffer_sub_data_u8_slice(glow::PIXEL_UNPACK_BUFFER, 0, data);
                    gl.tex_sub_image_2d(
                        glow::TEXTURE_2D,
                        0,
                        rx as i32,
                        ry as i32,
                        rw as i32,
                        rh as i32,
                        glow::RGBA,
                        glow::UNSIGNED_BYTE,
                        glow::PixelUnpackData::BufferOffset(0),
                    );
                } else {
                    gl.bind_buffer(glow::PIXEL_UNPACK_BUFFER, None);
                    gl.tex_sub_image_2d(
                        glow::TEXTURE_2D,
                        0,
                        rx as i32,
                        ry as i32,
                        rw as i32,
                        rh as i32,
                        glow::RGBA,
                        glow::UNSIGNED_BYTE,
                        glow::PixelUnpackData::Slice(Some(data)),
                    );
                }
                gl.bind_buffer(glow::PIXEL_UNPACK_BUFFER, prev_pbo);
            } else {
                gl.tex_sub_image_2d(
                    glow::TEXTURE_2D,
                    0,
                    rx as i32,
                    ry as i32,
                    rw as i32,
                    rh as i32,
                    glow::RGBA,
                    glow::UNSIGNED_BYTE,
                    glow::PixelUnpackData::Slice(Some(data)),
                );
            }
            gl.bind_texture(glow::TEXTURE_2D, prev_tex);
        }
    }

    /// Release GPU PBO handles cleanly when the OpenGL context exits.
    pub fn destroy(&mut self, gl: &glow::Context) {
        if let Some([b0, b1]) = self.pbos.take() {
            // SAFETY: handles were created on this context.
            unsafe {
                gl.delete_buffer(b0);
                gl.delete_buffer(b1);
            }
        }
    }
}

/// Upload `pixels`, tightly packed RGBA rows of a `width`×`height` frame, to the top-left corner
/// of `texture`. The buffer may be reused as soon as this returns.
#[cfg(test)]
pub fn upload_video_texture(
    gl: &glow::Context,
    texture: glow::Texture,
    width: u16,
    height: u16,
    pixels: &[u8],
) {
    debug_assert_eq!(pixels.len(), usize::from(width) * usize::from(height) * 4);
    // SAFETY: `texture` is a live 2D texture created by `create_video_texture`, and the binding
    // that was in effect is restored before returning.
    unsafe {
        let previous = bound_texture_2d(gl);
        gl.bind_texture(glow::TEXTURE_2D, Some(texture));
        gl.tex_sub_image_2d(
            glow::TEXTURE_2D,
            0,
            0,
            0,
            i32::from(width),
            i32::from(height),
            glow::RGBA,
            glow::UNSIGNED_BYTE,
            glow::PixelUnpackData::Slice(Some(pixels)),
        );
        gl.bind_texture(glow::TEXTURE_2D, previous);
    }
}

impl GraphicalFramebuffer {
    pub fn new(width: u16, height: u16) -> Self {
        let w = width.max(1);
        let h = height.max(1);
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        for px in rgba.chunks_exact_mut(4) {
            px[0] = 10;
            px[1] = 14;
            px[2] = 22;
            px[3] = 255;
        }
        Self {
            width: w,
            height: h,
            rgba,
            dirty: true,
            full_dirty: true,
            dirty_rect: None,
            texture: None,
            pending_video: None,
            show_video: false,
            video_slots: [None, None],
            active_video_slot: 0,
        }
    }

    /// Active native video texture currently presented on screen, if any.
    pub fn active_video(&self) -> Option<&VideoTexture> {
        self.video_slots[self.active_video_slot]
            .as_ref()
            .map(|slot| &slot.texture)
    }

    /// Adopt a decoded whole frame for the next GPU upload. Its size becomes the desktop size;
    /// the native video textures survive the change, the tile framebuffer is recreated, and any
    /// un-uploaded frame's dirty rect is unioned into the newcomer so partial uploads stay exact.
    pub fn set_video_frame(
        &mut self,
        width: u16,
        height: u16,
        frame: FdpFrame,
        dirty_rect: Option<VideoDirtyRect>,
    ) {
        if width == 0 || height == 0 {
            return;
        }
        let mut effective_dirty = dirty_rect;
        if width != self.width || height != self.height {
            let mut next = Self::new(width, height);
            next.video_slots = [self.video_slots[0].take(), self.video_slots[1].take()];
            next.active_video_slot = self.active_video_slot;
            for slot in next.video_slots.iter_mut().flatten() {
                slot.dirty = SlotDirty::Full;
            }
            *self = next;
            effective_dirty = None;
        } else if let Some(prev_pending) = self.pending_video.take() {
            effective_dirty = merge_video_dirty_rects(prev_pending.dirty_rect, effective_dirty);
        }
        // Replacing a frame that was never uploaded drops it, which returns its buffer.
        self.pending_video = Some(PendingVideoFrame {
            width,
            height,
            frame,
            dirty_rect: effective_dirty,
        });
    }

    /// Upload the pending frame into the inactive double-buffered native texture via async PBO
    /// sub-rect upload. Returns `false` and leaves the frame in place when the driver refuses a
    /// texture, so `blit_pending_video` can take over.
    pub fn upload_video(
        &mut self,
        gl: &glow::Context,
        pool: &VideoTexturePool,
        uploader: &mut VideoUploader,
        register: &mut dyn FnMut(u16, u16) -> Option<(egui::TextureId, glow::Texture)>,
    ) -> bool {
        let Some(pending) = self.pending_video.as_ref() else {
            return false;
        };
        let (width, height) = (pending.width, pending.height);
        if pending.frame.pixels().len() != usize::from(width) * usize::from(height) * 4 {
            // Not a frame of the announced size; there is nothing sensible to show.
            self.pending_video = None;
            return true;
        }

        // Propagate the incoming delta to every existing texture slot so whichever slot we flip to
        // always converges to the exact latest frame pixels.
        let delta = pending.dirty_rect;
        for slot in self.video_slots.iter_mut().flatten() {
            slot.dirty.mark(delta);
        }

        // Choose the inactive slot (slot 0 on the very first frame, slot 1 on frame 2+, alternating
        // thereafter) so we never mutate the texture GPU/DWM is still reading from last frame.
        let target_idx = if self.video_slots[0].is_none() {
            0
        } else if self.video_slots[1].is_none() {
            1
        } else {
            1 - self.active_video_slot
        };

        let needs_acquire = !self.video_slots[target_idx]
            .as_ref()
            .is_some_and(|slot| slot.texture.fits(width, height));
        if needs_acquire {
            // Acquiring first and dropping the old texture second keeps the pool from handing
            // this tab its own, too-small texture back.
            match pool.acquire(width, height, register) {
                Some(texture) => {
                    self.video_slots[target_idx] = Some(VideoSlot {
                        texture,
                        dirty: SlotDirty::Full,
                    });
                }
                None => {
                    // If slot 0 already exists and fits, fall back to uploading to slot 0 rather
                    // than failing completely on a constrained driver.
                    if target_idx == 1
                        && self.video_slots[0]
                            .as_ref()
                            .is_some_and(|slot| slot.texture.fits(width, height))
                    {
                        let slot = self.video_slots[0].as_mut().unwrap();
                        let rects = slot.dirty.upload_rects(width, height);
                        let pixels = pending.frame.pixels();
                        for r in rects {
                            uploader.upload_subrect(gl, slot.texture.native, width, height, pixels, r);
                        }
                        slot.dirty = SlotDirty::Clean;
                        self.active_video_slot = 0;
                        self.pending_video = None;
                        self.show_video = true;
                        return true;
                    }
                    return false;
                }
            }
        }

        let slot = self.video_slots[target_idx]
            .as_mut()
            .expect("a video texture slot was acquired above");
        let rects = slot.dirty.upload_rects(width, height);
        let pixels = pending.frame.pixels();
        for r in rects {
            uploader.upload_subrect(gl, slot.texture.native, width, height, pixels, r);
        }
        slot.dirty = SlotDirty::Clean;
        self.active_video_slot = target_idx;
        self.pending_video = None;
        self.show_video = true;
        true
    }

    /// For a renderer without a GL context: copy the pending frame into the tile framebuffer,
    /// which egui then uploads like any other full update.
    pub fn blit_pending_video(&mut self) {
        let Some(pending) = self.pending_video.take() else {
            return;
        };
        if self.rgba.len() == pending.frame.pixels().len() {
            self.rgba.copy_from_slice(pending.frame.pixels());
            self.dirty = true;
            self.full_dirty = true;
        }
    }

    #[inline]
    fn mark_dirty_rect(&mut self, x: usize, y: usize, w: usize, h: usize) {
        if w == 0 || h == 0 {
            return;
        }
        let x1 = x + w;
        let y1 = y + h;
        self.dirty_rect = Some(match self.dirty_rect {
            Some((ox0, oy0, ox1, oy1)) => (ox0.min(x), oy0.min(y), ox1.max(x1), oy1.max(y1)),
            None => (x, y, x1, y1),
        });
        self.dirty = true;
    }

    /// Extract a contiguous RGBA slice for sub-rectangle `[x0..x1, y0..y1]` for `TextureHandle::set_partial`.
    pub fn copy_sub_rgba(&self, x0: usize, y0: usize, x1: usize, y1: usize) -> Vec<u8> {
        let fb_w = self.width as usize;
        let w = x1.saturating_sub(x0);
        let h = y1.saturating_sub(y0);
        let row_bytes = w * 4;
        let stride = fb_w * 4;
        let mut out = vec![0u8; row_bytes * h];
        for row in 0..h {
            let src_off = (y0 + row) * stride + x0 * 4;
            let dst_off = row * row_bytes;
            out[dst_off..dst_off + row_bytes]
                .copy_from_slice(&self.rgba[src_off..src_off + row_bytes]);
        }
        out
    }

    pub fn apply_rect(&mut self, update: &GfxRectUpdate) {
        if update.desktop_w != self.width || update.desktop_h != self.height {
            if update.desktop_w > 0 && update.desktop_h > 0 {
                *self = Self::new(update.desktop_w, update.desktop_h);
            }
        }
        let fb_w = self.width as usize;
        let fb_h = self.height as usize;
        let rw = update.width as usize;
        let rh = update.height as usize;
        let rx = update.x as usize;
        let ry = update.y as usize;
        if rw == 0 || rh == 0 || rx >= fb_w || ry >= fb_h {
            return;
        }
        let copy_w = rw.min(fb_w - rx);
        let copy_h = rh.min(fb_h - ry);
        let src_stride = rw * 4;
        let dst_stride = fb_w * 4;
        let copy_bytes = copy_w * 4;
        for row in 0..copy_h {
            let src_off = row * src_stride;
            let dst_off = (ry + row) * dst_stride + rx * 4;
            if src_off + copy_bytes <= update.rgba.len() && dst_off + copy_bytes <= self.rgba.len()
            {
                self.rgba[dst_off..dst_off + copy_bytes]
                    .copy_from_slice(&update.rgba[src_off..src_off + copy_bytes]);
            }
        }
        self.mark_dirty_rect(rx, ry, copy_w, copy_h);
    }

    pub fn apply_fdp_tiles(&mut self, desktop_w: u16, desktop_h: u16, tiles: &[FdpTileRect]) {
        if desktop_w > 0 && desktop_h > 0 && (desktop_w != self.width || desktop_h != self.height) {
            *self = Self::new(desktop_w, desktop_h);
        }
        let fb_w = self.width as usize;
        let fb_h = self.height as usize;
        let dst_stride = fb_w * 4;
        for tile in tiles {
            let rw = tile.width as usize;
            let rh = tile.height as usize;
            let rx = tile.x as usize;
            let ry = tile.y as usize;
            if rw == 0 || rh == 0 || rx >= fb_w || ry >= fb_h {
                continue;
            }
            let copy_w = rw.min(fb_w - rx);
            let copy_h = rh.min(fb_h - ry);
            let src_stride = rw * 4;
            let copy_bytes = copy_w * 4;
            for row in 0..copy_h {
                let src_off = row * src_stride;
                let dst_off = (ry + row) * dst_stride + rx * 4;
                if src_off + copy_bytes <= tile.rgba.len() && dst_off + copy_bytes <= self.rgba.len()
                {
                    self.rgba[dst_off..dst_off + copy_bytes]
                        .copy_from_slice(&tile.rgba[src_off..src_off + copy_bytes]);
                }
            }
            self.mark_dirty_rect(rx, ry, copy_w, copy_h);
        }
        if !tiles.is_empty() {
            self.dirty = true;
            // The server sends a full tile frame when it falls back from video to tiles, so
            // the tile framebuffer is whole again and takes the screen back.
            self.show_video = false;
        }
    }
}

pub struct TerminalState {
    pub parser: vt100::Parser,
    pub cols: u16,
    pub rows: u16,
    pub pipeline: Arc<Mutex<TerminalPipeline>>,
    pub syntax_highlight: bool,
    pub logging_path: Option<String>,
    pub selection_anchor: Option<(u16, u16)>,
    pub selection_end: Option<(u16, u16)>,
    pub search_open: bool,
    pub search_query: String,
    pub font_size: f32,
}

impl TerminalState {
    pub fn new(cols: u16, rows: u16, syntax_highlight: bool) -> Self {
        let c = NonZeroU16::new(cols.max(10)).unwrap();
        let r = NonZeroU16::new(rows.max(4)).unwrap();
        Self {
            parser: vt100::Parser::new(r, c, 5000),
            cols: c.get(),
            rows: r.get(),
            pipeline: Arc::new(Mutex::new(TerminalPipeline::new(syntax_highlight))),
            syntax_highlight,
            logging_path: None,
            selection_anchor: None,
            selection_end: None,
            search_open: false,
            search_query: String::new(),
            font_size: 14.0,
        }
    }
}

#[allow(dead_code)]
pub struct RdpUiState {
    pub engine: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub detached: bool,
    pub bar_hidden: bool,
    pub auto_fit: bool,
    pub zoom_percent: u32,
    pub desktop_w: u32,
    pub desktop_h: u32,
    pub desktop_scale: u32,
    pub keyboard_hook_mode: i32,
    pub last_modifiers: egui::Modifiers,
    pub last_rect_phys: (i32, i32, i32, i32),
    pub last_monitor_dpi: u32,
    pub last_move_gen: u64,
    pub pending_fit_at: Option<std::time::Instant>,
    pub initial_fit_done: bool,
    pub connected_at: std::time::Instant,
    pub last_mouse_sent: std::time::Instant,
}

#[allow(dead_code)]
pub struct FdpUiState {
    pub transport: String,
    pub backend_name: String,
    pub desktop_env: String,
    pub display_server: String,
    pub hostname: String,
    pub os_pretty_name: String,
    pub displays: Vec<DisplayInfo>,
    pub active_display_id: u32,
    pub supports_dynamic_resize: bool,
    pub is_virtual_session: bool,
    pub target_fps: u16,
    pub quality: u8,
    pub lossless_text: bool,
    pub stats_fps_x10: u16,
    pub stats_kbps: u32,
    pub stats_capture_us: u32,
    pub stats_encode_us: u32,
    pub stats_dirty_pct: u8,
    /// Server-side whole-frame video encoder in use (e.g. `h264_nvenc`); empty in tile mode.
    pub stats_encoder: String,
    pub cursor_visible: bool,
    pub cursor_pos: (i16, i16),
    pub cursor_hotspot: (u16, u16),
    pub cursor_size: (u16, u16),
    pub cursor_rgba: Vec<u8>,
    pub cursor_dirty: bool,
    pub cursor_tex: Option<egui::TextureHandle>,
    pub last_pane_phys: (u16, u16),
    pub last_pointer_xy: Option<(u16, u16)>,
    pub pending_resize_at: Option<std::time::Instant>,
    pub last_remote_clipboard: String,
    pub show_diag_drawer: bool,
    pub all_black_frames: u32,
    pub server_notices: Vec<String>,
    /// Shared throttle state so both the UI thread and background FDP pump can drop `ferrumd`
    /// down to 2 FPS while the tab is hidden or the window is minimized, and restore immediately.
    pub throttle: Arc<FdpStreamThrottle>,
    pub hidden_since: Option<Instant>,
}

/// Shared FDP stream throttling state synchronized between the UI tab and its async event pump.
pub struct FdpStreamThrottle {
    pub target_fps: AtomicU16,
    pub quality: AtomicU8,
    pub lossless_text: AtomicBool,
    pub server_throttled: AtomicBool,
    pub cmd_tx: Mutex<Option<tokio_mpsc::Sender<FdpInputCmd>>>,
}

impl FdpStreamThrottle {
    pub fn new(target_fps: u16, quality: u8, lossless_text: bool) -> Self {
        Self {
            target_fps: AtomicU16::new(target_fps),
            quality: AtomicU8::new(quality),
            lossless_text: AtomicBool::new(lossless_text),
            server_throttled: AtomicBool::new(false),
            cmd_tx: Mutex::new(None),
        }
    }

    pub fn set_sender(&self, tx: tokio_mpsc::Sender<FdpInputCmd>) {
        if let Ok(mut guard) = self.cmd_tx.lock() {
            *guard = Some(tx);
        }
    }

    /// Request low-FPS idle mode from `ferrumd` when hidden/minimized. Returns `true` if sent.
    pub fn throttle_if_needed(&self) -> bool {
        if self.server_throttled.swap(true, Ordering::SeqCst) {
            return false;
        }
        let cmd = FdpInputCmd::QualityHint(QualityHint {
            target_fps: 2,
            quality: self.quality.load(Ordering::Relaxed),
            lossless_text: self.lossless_text.load(Ordering::Relaxed),
            request_keyframe: false,
        });
        if let Ok(guard) = self.cmd_tx.lock() {
            if let Some(ref tx) = *guard {
                let _ = tx.try_send(cmd);
                return true;
            }
        }
        false
    }

    /// Restore the user's configured target FPS + request an immediate keyframe on visibility.
    pub fn restore_if_throttled(&self) -> bool {
        if !self.server_throttled.swap(false, Ordering::SeqCst) {
            return false;
        }
        let cmd = FdpInputCmd::QualityHint(QualityHint {
            target_fps: self.target_fps.load(Ordering::Relaxed).max(5),
            quality: self.quality.load(Ordering::Relaxed),
            lossless_text: self.lossless_text.load(Ordering::Relaxed),
            request_keyframe: true,
        });
        if let Ok(guard) = self.cmd_tx.lock() {
            if let Some(ref tx) = *guard {
                let _ = tx.try_send(cmd);
                return true;
            }
        }
        false
    }
}

/// Shared visibility state used by background session pumps to avoid waking OpenGL for hidden
/// tabs or minimized windows and to cap unfocused multi-monitor frame rates.
pub struct RenderVisibility {
    main_hwnd: isize,
    visible_tabs: Mutex<HashSet<Uuid>>,
}

impl RenderVisibility {
    pub fn new(main_hwnd: isize) -> Self {
        Self {
            main_hwnd,
            visible_tabs: Mutex::new(HashSet::new()),
        }
    }

    pub fn set_visible_tabs(&self, ids: impl IntoIterator<Item = Uuid>) {
        if let Ok(mut guard) = self.visible_tabs.lock() {
            guard.clear();
            guard.extend(ids);
        }
    }

    #[inline]
    pub fn is_minimized(&self) -> bool {
        #[cfg(windows)]
        {
            proto_rdp::native_win::is_window_minimized_on_ui_thread(self.main_hwnd)
        }
        #[cfg(not(windows))]
        {
            let _ = self.main_hwnd;
            false
        }
    }

    #[inline]
    pub fn is_foreground(&self) -> bool {
        #[cfg(windows)]
        {
            proto_rdp::native_win::is_window_foreground_on_ui_thread(self.main_hwnd)
        }
        #[cfg(not(windows))]
        {
            let _ = self.main_hwnd;
            true
        }
    }

    #[inline]
    pub fn is_tab_visible(&self, tab_id: Uuid) -> bool {
        if self.is_minimized() {
            return false;
        }
        self.visible_tabs
            .lock()
            .map(|set| set.is_empty() || set.contains(&tab_id))
            .unwrap_or(true)
    }
}

/// Per-stream repaint coalescer so bursty remote frames or terminal output never flood egui with
/// back-to-back OpenGL redraws faster than the active refresh ceiling while still guaranteeing
/// the very last frame of any burst is always presented.
#[derive(Default)]
pub struct StreamRepaintPacer {
    last_wake: Option<Instant>,
    scheduled_at: Option<Instant>,
}

impl StreamRepaintPacer {
    pub fn wake_paced(&mut self, ctx: &egui::Context, min_interval: Duration) {
        let now = Instant::now();
        if self
            .last_wake
            .is_none_or(|prev| now.duration_since(prev) >= min_interval)
        {
            self.last_wake = Some(now);
            self.scheduled_at = None;
            ctx.request_repaint();
        } else if let Some(prev) = self.last_wake {
            let target = prev + min_interval;
            if self.scheduled_at.is_none_or(|s| s > target) {
                self.scheduled_at = Some(target);
                ctx.request_repaint_after(target.saturating_duration_since(now));
            }
        }
    }
}

pub struct EditorTabState {
    pub ssh_runtime_id: Uuid,
    pub remote_path: String,
    pub original_text: String,
    pub content: String,
    pub show_diff: bool,
    pub saving: bool,
}

pub struct RuntimeTab {
    pub id: Uuid,
    pub session_id: Option<String>,
    pub title: String,
    pub protocol: ProtocolKind,
    pub status: SessionStatus,
    pub error: Option<String>,
    pub cwd: Option<String>,
    pub sftp_available: bool,
    pub scp_fallback: bool,
    pub x11_active: bool,
    pub monitor_metrics: Option<RemoteSystemMetrics>,
    pub backend: SessionBackend,
    pub terminal: Option<TerminalState>,
    pub rdp: Option<RdpUiState>,
    pub fdp: Option<FdpUiState>,
    pub gfx: Option<GraphicalFramebuffer>,
    pub editor: Option<EditorTabState>,
}

/// Tag a client event with the runtime tab it belongs to.
fn fdp_app_event(runtime_id: Uuid, ev: FdpClientEvent) -> AppEvent {
    match ev {
        FdpClientEvent::Connected(hello) => AppEvent::FdpConnected { runtime_id, hello },
        FdpClientEvent::TileBatch {
            display_id,
            desktop_w,
            desktop_h,
            tiles,
        } => AppEvent::FdpTileBatch {
            runtime_id,
            display_id,
            desktop_w,
            desktop_h,
            tiles,
        },
        FdpClientEvent::VideoFrame {
            display_id,
            width,
            height,
            frame,
            dirty_rect,
        } => AppEvent::FdpVideoFrame {
            runtime_id,
            display_id,
            width,
            height,
            frame,
            dirty_rect,
        },
        FdpClientEvent::Cursor(cursor) => AppEvent::FdpCursor { runtime_id, cursor },
        FdpClientEvent::Topology(topo) => AppEvent::FdpTopology {
            runtime_id,
            displays: topo.displays,
            active_display_id: topo.active_display_id,
        },
        FdpClientEvent::ClipboardText(text) => AppEvent::FdpClipboard { runtime_id, text },
        FdpClientEvent::Stats(stats) => AppEvent::FdpStats { runtime_id, stats },
        FdpClientEvent::Notice { fatal, message } => AppEvent::FdpNotice {
            runtime_id,
            fatal,
            message,
        },
    }
}

pub enum AppEvent {
    TerminalBytes {
        runtime_id: Uuid,
        bytes: Vec<u8>,
        detected_cwd: Option<String>,
    },
    SessionReady {
        runtime_id: Uuid,
        backend: SessionBackend,
        sftp_available: bool,
        scp_fallback: bool,
        x11_active: bool,
        initial_cwd: Option<String>,
        desktop_size: Option<(u16, u16)>,
    },
    SessionClosed {
        runtime_id: Uuid,
        error: Option<String>,
    },
    MonitorMetrics {
        runtime_id: Uuid,
        metrics: RemoteSystemMetrics,
    },
    GfxFrame {
        runtime_id: Uuid,
        rect: GfxRectUpdate,
    },
    FdpConnected {
        runtime_id: Uuid,
        hello: ServerHello,
    },
    FdpTileBatch {
        runtime_id: Uuid,
        display_id: u32,
        desktop_w: u16,
        desktop_h: u16,
        tiles: Vec<FdpTileRect>,
    },
    FdpVideoFrame {
        runtime_id: Uuid,
        display_id: u32,
        width: u16,
        height: u16,
        frame: FdpFrame,
        dirty_rect: Option<VideoDirtyRect>,
    },
    FdpCursor {
        runtime_id: Uuid,
        cursor: CursorUpdate,
    },
    FdpTopology {
        runtime_id: Uuid,
        displays: Vec<DisplayInfo>,
        active_display_id: Option<u32>,
    },
    FdpClipboard {
        runtime_id: Uuid,
        text: String,
    },
    FdpStats {
        runtime_id: Uuid,
        stats: ServerStats,
    },
    FdpNotice {
        runtime_id: Uuid,
        fatal: bool,
        message: String,
    },
    RdpDetachedChanged {
        runtime_id: Uuid,
        detached: bool,
    },
    SftpListed {
        runtime_id: Uuid,
        path: String,
        result: Result<Vec<RemoteFileEntry>, String>,
    },
    SftpFileLoaded {
        ssh_runtime_id: Uuid,
        remote_path: String,
        result: Result<String, String>,
    },
    SftpFileSaved {
        editor_tab_id: Uuid,
        saved_content: String,
        result: Result<(), String>,
    },
    SftpActionDone {
        runtime_id: Uuid,
        refresh_path: String,
        message: Result<String, String>,
    },
    TunnelStarted {
        rule_id: String,
        result: Result<SshTunnelHandle, String>,
    },
    PortScanFinished {
        results: Vec<PortScanResult>,
    },
    HttpServerChanged {
        result: Result<BuiltinHttpServer, String>,
    },
    X11StatusUpdated(X11ServerStatus),
    Toast {
        level: ToastLevel,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warn,
    Error,
}

pub struct SessionManager {
    pub rt: Runtime,
    pub vault: Arc<VaultStore>,
    pub event_tx: std_mpsc::Sender<AppEvent>,
    pub event_rx: std_mpsc::Receiver<AppEvent>,
    pub ctx: egui::Context,
    pub main_hwnd: isize,
    pub visibility: Arc<RenderVisibility>,
    pub local_shells: Vec<LocalShellProfile>,
    pub active_tunnels: HashMap<String, SshTunnelHandle>,
    pub http_server: Option<BuiltinHttpServer>,
    pub x11: Arc<X11SidecarManager>,
    pub x11_status: X11ServerStatus,
}

impl SessionManager {
    pub fn new(ctx: egui::Context, main_hwnd: isize) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        let vault = Arc::new(VaultStore::open_auto()?);
        let (event_tx, event_rx) = std_mpsc::channel();
        let local_shells = discover_local_shells();
        let x11 = Arc::new(X11SidecarManager::default());
        let x11_status = X11ServerStatus {
            running: false,
            display: "127.0.0.1:0.0".to_string(),
            port: 6000,
            binary_path: X11SidecarManager::find_xserver_binary(),
            managed_by_app: false,
        };

        let mgr = Self {
            rt,
            vault,
            event_tx,
            event_rx,
            ctx,
            main_hwnd,
            visibility: Arc::new(RenderVisibility::new(main_hwnd)),
            local_shells,
            active_tunnels: HashMap::new(),
            http_server: None,
            x11,
            x11_status,
        };
        mgr.refresh_x11_status();
        Ok(mgr)
    }

    pub fn emit(&self, ev: AppEvent) {
        let _ = self.event_tx.send(ev);
        self.ctx.request_repaint();
    }

    pub fn emit_toast(&self, level: ToastLevel, message: impl Into<String>) {
        self.emit(AppEvent::Toast {
            level,
            message: message.into(),
        });
    }

    pub fn refresh_x11_status(&self) {
        let x11 = self.x11.clone();
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let st = x11.status().await;
            let _ = tx.send(AppEvent::X11StatusUpdated(st));
            ctx.request_repaint();
        });
    }

    pub fn vault_status(&self) -> VaultStatus {
        self.vault.status().unwrap_or(VaultStatus {
            portable_mode: false,
            data_dir: String::new(),
            has_master_password: false,
            unlocked: false,
        })
    }

    pub fn open_local_shell(&self, profile: &LocalShellProfile, cols: u16, rows: u16) -> Result<RuntimeTab> {
        let id = Uuid::new_v4();
        let term = TerminalState::new(cols, rows, true);
        let pipeline = term.pipeline.clone();
        let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);

        let ev_tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        let vis = self.visibility.clone();
        let exit_tx = self.event_tx.clone();
        let exit_ctx = self.ctx.clone();

        self.rt.spawn(async move {
            let mut pacer = StreamRepaintPacer::default();
            while let Some(first) = out_rx.recv().await {
                let mut raw = first;
                while let Ok(more) = out_rx.try_recv() {
                    raw.extend_from_slice(&more);
                }
                let processed = {
                    let mut p = pipeline.lock().unwrap();
                    p.process(&raw)
                };
                let _ = ev_tx.send(AppEvent::TerminalBytes {
                    runtime_id: id,
                    bytes: processed.bytes,
                    detected_cwd: processed.detected_cwd,
                });
                if vis.is_tab_visible(id) {
                    let interval = if vis.is_foreground() {
                        Duration::from_millis(16)
                    } else {
                        Duration::from_millis(66)
                    };
                    pacer.wake_paced(&ctx, interval);
                }
            }
        });

        let handle = {
            let _guard = self.rt.enter();
            PtySessionHandle::spawn(
                &profile.program,
                &profile.args,
                None,
                cols,
                rows,
                out_tx,
                Box::new(move |err| {
                    let _ = exit_tx.send(AppEvent::SessionClosed {
                        runtime_id: id,
                        error: err,
                    });
                    exit_ctx.request_repaint();
                }),
            )?
        };

        Ok(RuntimeTab {
            id,
            session_id: None,
            title: profile.name.clone(),
            protocol: profile.protocol,
            status: SessionStatus::Active,
            error: None,
            cwd: None,
            sftp_available: false,
            scp_fallback: false,
            x11_active: false,
            monitor_metrics: None,
            backend: SessionBackend::Pty(Arc::new(Mutex::new(handle))),
            terminal: Some(term),
            rdp: None,
            fdp: None,
            gfx: None,
            editor: None,
        })
    }

    pub fn open_session(&self, cfg: &SessionConfig, cols: u16, rows: u16, view_rect: (i32, i32, i32, i32)) -> Result<Option<RuntimeTab>> {
        if !cfg.id.is_empty() {
            let _ = self.vault.touch_session_connected(&cfg.id);
        }

        let cred = match cfg.credential_id.as_deref() {
            Some(cid) if !cid.is_empty() => self.vault.resolve_credential(cid).ok().flatten(),
            _ => None,
        };

        match cfg.protocol {
            ProtocolKind::LocalShell | ProtocolKind::Wsl => {
                let (program, args) = if cfg.protocol == ProtocolKind::Wsl {
                    let distro = cfg
                        .options
                        .wsl_distro
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| cfg.host.clone());
                    let a = if distro.is_empty() || distro == "localhost" {
                        Vec::new()
                    } else {
                        vec!["-d".to_string(), distro]
                    };
                    ("wsl.exe".to_string(), a)
                } else {
                    (
                        cfg.options
                            .shell_program
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "powershell.exe".to_string()),
                        cfg.options.shell_args.clone(),
                    )
                };

                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let vis = self.visibility.clone();
                let exit_tx = self.event_tx.clone();
                let exit_ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    let mut pacer = StreamRepaintPacer::default();
                    while let Some(first) = out_rx.recv().await {
                        let mut raw = first;
                        while let Ok(more) = out_rx.try_recv() {
                            raw.extend_from_slice(&more);
                        }
                        let processed = {
                            let mut p = pipeline.lock().unwrap();
                            p.process(&raw)
                        };
                        let _ = ev_tx.send(AppEvent::TerminalBytes {
                            runtime_id: id,
                            bytes: processed.bytes,
                            detected_cwd: processed.detected_cwd,
                        });
                        if vis.is_tab_visible(id) {
                            let interval = if vis.is_foreground() {
                                Duration::from_millis(16)
                            } else {
                                Duration::from_millis(66)
                            };
                            pacer.wake_paced(&ctx, interval);
                        }
                    }
                });

                let handle = {
                    let _guard = self.rt.enter();
                    PtySessionHandle::spawn(
                        &program,
                        &args,
                        cfg.options.working_dir.as_deref(),
                        cols,
                        rows,
                        out_tx,
                        Box::new(move |err| {
                            let _ = exit_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            exit_ctx.request_repaint();
                        }),
                    )?
                };

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: cfg.protocol,
                    status: SessionStatus::Active,
                    error: None,
                    cwd: cfg.options.working_dir.clone(),
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Pty(Arc::new(Mutex::new(handle))),
                    terminal: Some(term),
                    rdp: None,
                    fdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Ssh | ProtocolKind::Sftp => {
                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let proxy_password = self.resolve_proxy_password(cfg);
                let target = SshConnectTarget {
                    config: cfg.clone(),
                    credential: cred,
                    proxy_password,
                };
                let jump_chain = self.resolve_jump_chain(cfg);
                let x11_port = self.x11_status.port;
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let vis = self.visibility.clone();

                self.rt.spawn(async move {
                    let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                    let (mon_tx, mut mon_rx) = tokio_mpsc::channel::<RemoteSystemMetrics>(32);

                    let ev_out = ev_tx.clone();
                    let ctx_out = ctx.clone();
                    let vis_out = vis.clone();
                    let pipe_bg = pipeline.clone();
                    tokio::spawn(async move {
                        let mut pacer = StreamRepaintPacer::default();
                        while let Some(first) = out_rx.recv().await {
                            let mut raw = first;
                            while let Ok(more) = out_rx.try_recv() {
                                raw.extend_from_slice(&more);
                            }
                            let processed = {
                                let mut p = pipe_bg.lock().unwrap();
                                p.process(&raw)
                            };
                            let _ = ev_out.send(AppEvent::TerminalBytes {
                                runtime_id: id,
                                bytes: processed.bytes,
                                detected_cwd: processed.detected_cwd,
                            });
                            if vis_out.is_tab_visible(id) {
                                let interval = if vis_out.is_foreground() {
                                    Duration::from_millis(16)
                                } else {
                                    Duration::from_millis(66)
                                };
                                pacer.wake_paced(&ctx_out, interval);
                            }
                        }
                    });

                    let ev_mon = ev_tx.clone();
                    let ctx_mon = ctx.clone();
                    let vis_mon = vis.clone();
                    tokio::spawn(async move {
                        while let Some(m) = mon_rx.recv().await {
                            let _ = ev_mon.send(AppEvent::MonitorMetrics {
                                runtime_id: id,
                                metrics: m,
                            });
                            // Avoid triggering background OpenGL SwapBuffers every 2s while a
                            // local 3D game is running in the foreground or this SSH tab is hidden.
                            if vis_mon.is_tab_visible(id) && vis_mon.is_foreground() {
                                ctx_mon.request_repaint();
                            }
                        }
                    });

                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match SshSessionHandle::connect(
                        id.to_string(),
                        target,
                        jump_chain,
                        cols,
                        rows,
                        x11_port,
                        out_tx,
                        mon_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(handle) => {
                            let sftp_avail = handle.sftp_available;
                            let scp_fb = handle.scp_fallback;
                            let x11_act = handle.x11_active;
                            let init_cwd = Some(handle.initial_cwd.clone());
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::Ssh(Arc::new(RwLock::new(handle))),
                                sftp_available: sftp_avail,
                                scp_fallback: scp_fb,
                                x11_active: x11_act,
                                initial_cwd: init_cwd,
                                desktop_size: None,
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: cfg.protocol,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: Some(term),
                    rdp: None,
                    fdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Telnet => {
                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let host = cfg.host.clone();
                let port = if cfg.port == 0 { 23 } else { cfg.port };
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let vis = self.visibility.clone();

                self.rt.spawn(async move {
                    let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                    let ev_out = ev_tx.clone();
                    let ctx_out = ctx.clone();
                    let vis_out = vis.clone();
                    tokio::spawn(async move {
                        let mut pacer = StreamRepaintPacer::default();
                        while let Some(first) = out_rx.recv().await {
                            let mut raw = first;
                            while let Ok(more) = out_rx.try_recv() {
                                raw.extend_from_slice(&more);
                            }
                            let processed = {
                                let mut p = pipeline.lock().unwrap();
                                p.process(&raw)
                            };
                            let _ = ev_out.send(AppEvent::TerminalBytes {
                                runtime_id: id,
                                bytes: processed.bytes,
                                detected_cwd: processed.detected_cwd,
                            });
                            if vis_out.is_tab_visible(id) {
                                let interval = if vis_out.is_foreground() {
                                    Duration::from_millis(16)
                                } else {
                                    Duration::from_millis(66)
                                };
                                pacer.wake_paced(&ctx_out, interval);
                            }
                        }
                    });
                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match TelnetSessionHandle::connect(
                        &host,
                        port,
                        cols,
                        rows,
                        out_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(h) => {
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::Telnet(Arc::new(h)),
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                initial_cwd: None,
                                desktop_size: None,
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Telnet,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: Some(term),
                    rdp: None,
                    fdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Serial => {
                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let port_name = cfg
                    .options
                    .serial_port
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| cfg.host.clone());
                let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let vis = self.visibility.clone();
                let close_tx = self.event_tx.clone();
                let close_ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    let mut pacer = StreamRepaintPacer::default();
                    while let Some(first) = out_rx.recv().await {
                        let mut raw = first;
                        while let Ok(more) = out_rx.try_recv() {
                            raw.extend_from_slice(&more);
                        }
                        let processed = {
                            let mut p = pipeline.lock().unwrap();
                            p.process(&raw)
                        };
                        let _ = ev_tx.send(AppEvent::TerminalBytes {
                            runtime_id: id,
                            bytes: processed.bytes,
                            detected_cwd: processed.detected_cwd,
                        });
                        if vis.is_tab_visible(id) {
                            let interval = if vis.is_foreground() {
                                Duration::from_millis(16)
                            } else {
                                Duration::from_millis(66)
                            };
                            pacer.wake_paced(&ctx, interval);
                        }
                    }
                });

                let handle = SerialSessionHandle::open(
                    &port_name,
                    cfg.options.serial_baud.max(9600),
                    cfg.options.serial_data_bits,
                    cfg.options.serial_stop_bits,
                    &cfg.options.serial_parity,
                    out_tx,
                    Box::new(move |err| {
                        let _ = close_tx.send(AppEvent::SessionClosed {
                            runtime_id: id,
                            error: err,
                        });
                        close_ctx.request_repaint();
                    }),
                )?;

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Serial,
                    status: SessionStatus::Active,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Serial(Arc::new(handle)),
                    terminal: Some(term),
                    rdp: None,
                    fdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Rdp => {
                // CRITICAL USERNAME FIX: Always prefer session.username over credential.username,
                // and never fall back to stale "root" on Windows RDP sessions!
                let raw_user = cfg
                    .username
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .or_else(|| {
                        cred.as_ref()
                            .map(|c| c.username.trim().to_string())
                            .filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("root"))
                    })
                    .unwrap_or_default();

                let (domain, username) = match cfg
                    .options
                    .rdp_domain
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    Some(d) => (Some(d.to_string()), raw_user),
                    None => {
                        if let Some((d, u)) = raw_user.split_once('\\') {
                            (Some(d.to_string()), u.to_string())
                        } else {
                            (None, raw_user)
                        }
                    }
                };

                let password = cred
                    .as_ref()
                    .and_then(|c| c.secret.clone())
                    .unwrap_or_default();
                let port = if cfg.port == 0 { 3389 } else { cfg.port };
                let engine = if cfg.options.rdp_use_native_mstsc
                    || cfg.options.rdp_engine == "mstsc_external"
                {
                    "mstsc_external"
                } else if cfg.options.rdp_engine == "ironrdp" {
                    "ironrdp"
                } else {
                    "native_embed"
                };

                if engine == "mstsc_external" {
                    let full_user = match &domain {
                        Some(d) if !username.is_empty() => Some(format!("{d}\\{username}")),
                        _ if !username.is_empty() => Some(username.clone()),
                        _ => None,
                    };
                    proto_rdp::launch_native_mstsc(
                        &cfg.host,
                        port,
                        full_user.as_deref(),
                        cfg.options.rdp_width.max(1024),
                        cfg.options.rdp_height.max(720),
                    )?;
                    self.emit_toast(
                        ToastLevel::Success,
                        format!("已通过系统 mstsc.exe 启动 RDP: {}:{}", cfg.host, port),
                    );
                    return Ok(None);
                }

                let id = Uuid::new_v4();

                if engine == "native_embed" {
                    #[cfg(windows)]
                    {
                        let (vx, vy, vw, vh) = view_rect;
                        let init_w = vw.max(800);
                        let init_h = vh.max(560);
                        let hook_mode = cfg.options.rdp_keyboard_hook_mode.clamp(0, 2);
                        let native_cfg = proto_rdp::native_win::NativeRdpConfig {
                            host: cfg.host.clone(),
                            port,
                            username: username.clone(),
                            password,
                            domain: domain.clone(),
                            title: cfg.name.clone(),
                            width: cfg.options.rdp_width.max(1024) as u32,
                            height: cfg.options.rdp_height.max(720) as u32,
                            view_x: vx,
                            view_y: vy,
                            view_w: init_w,
                            view_h: init_h,
                            keyboard_hook_mode: hook_mode,
                        };
                        let ev_det = self.event_tx.clone();
                        let ctx_det = self.ctx.clone();
                        let on_detached = Arc::new(move |detached: bool| {
                            let _ = ev_det.send(AppEvent::RdpDetachedChanged {
                                runtime_id: id,
                                detached,
                            });
                            ctx_det.request_repaint();
                        });

                        let (desk_w, desk_h, desk_scale) =
                            proto_rdp::native_win::create_embedded_rdp_on_ui_thread(
                                id,
                                self.main_hwnd,
                                native_cfg,
                                on_detached,
                            )?;

                        return Ok(Some(RuntimeTab {
                            id,
                            session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                            title: cfg.name.clone(),
                            protocol: ProtocolKind::Rdp,
                            status: SessionStatus::Active,
                            error: None,
                            cwd: None,
                            sftp_available: false,
                            scp_fallback: false,
                            x11_active: false,
                            monitor_metrics: None,
                            backend: SessionBackend::RdpNative,
                            terminal: None,
                            rdp: Some(RdpUiState {
                                engine: "native_embed".to_string(),
                                host: cfg.host.clone(),
                                port,
                                username,
                                domain,
                                detached: false,
                                bar_hidden: false,
                                auto_fit: true,
                                zoom_percent: 100,
                                desktop_w: desk_w,
                                desktop_h: desk_h,
                                desktop_scale: desk_scale,
                                keyboard_hook_mode: hook_mode,
                                last_modifiers: egui::Modifiers::NONE,
                                last_rect_phys: (vx, vy, init_w, init_h),
                                last_monitor_dpi: proto_rdp::native_win::get_window_dpi(self.main_hwnd),
                                last_move_gen: proto_rdp::native_win::main_window_move_generation(),
                                pending_fit_at: Some(
                                    std::time::Instant::now()
                                        + std::time::Duration::from_millis(1600),
                                ),
                                initial_fit_done: false,
                                connected_at: std::time::Instant::now(),
                                last_mouse_sent: std::time::Instant::now(),
                            }),
                            fdp: None,
                            gfx: None,
                            editor: None,
                        }));
                    }
                }

                // Pure-Rust IronRDP fallback engine
                let width = cfg.options.rdp_width.max(1024);
                let height = cfg.options.rdp_height.max(720);
                let host = cfg.host.clone();
                let user_clone = username.clone();
                let dom_clone = domain.clone();
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let vis = self.visibility.clone();

                self.rt.spawn(async move {
                    let (frame_tx, mut frame_rx) = tokio_mpsc::channel::<GfxRectUpdate>(32);
                    let ev_f = ev_tx.clone();
                    let ctx_f = ctx.clone();
                    let vis_f = vis.clone();
                    tokio::spawn(async move {
                        let mut pacer = StreamRepaintPacer::default();
                        while let Some(first) = frame_rx.recv().await {
                            let _ = ev_f.send(AppEvent::GfxFrame {
                                runtime_id: id,
                                rect: first,
                            });
                            while let Ok(rect) = frame_rx.try_recv() {
                                let _ = ev_f.send(AppEvent::GfxFrame {
                                    runtime_id: id,
                                    rect,
                                });
                            }
                            if vis_f.is_tab_visible(id) {
                                let interval = if vis_f.is_foreground() {
                                    Duration::from_millis(16)
                                } else {
                                    Duration::from_millis(33)
                                };
                                pacer.wake_paced(&ctx_f, interval);
                            }
                        }
                    });
                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match RdpSessionHandle::connect(
                        host,
                        port,
                        user_clone,
                        password,
                        dom_clone,
                        width,
                        height,
                        frame_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(h) => {
                            let dw = h.desktop_width;
                            let dh = h.desktop_height;
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::RdpIron(Arc::new(h)),
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                initial_cwd: None,
                                desktop_size: Some((dw, dh)),
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Rdp,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: None,
                    rdp: Some(RdpUiState {
                        engine: "ironrdp".to_string(),
                        host: cfg.host.clone(),
                        port,
                        username,
                        domain,
                        detached: false,
                        bar_hidden: false,
                        auto_fit: true,
                        zoom_percent: 100,
                        desktop_w: width as u32,
                        desktop_h: height as u32,
                        desktop_scale: 100,
                        keyboard_hook_mode: 1,
                        last_modifiers: egui::Modifiers::NONE,
                        last_rect_phys: (0, 0, 0, 0),
                        last_monitor_dpi: 96,
                        last_move_gen: 0,
                        pending_fit_at: None,
                        initial_fit_done: true,
                        connected_at: std::time::Instant::now(),
                        last_mouse_sent: std::time::Instant::now(),
                    }),
                    fdp: None,
                    gfx: Some(GraphicalFramebuffer::new(width, height)),
                    editor: None,
                }))
            }

            ProtocolKind::FerrumDesk => {
                let id = Uuid::new_v4();
                let is_tcp = cfg.options.fdp_transport.eq_ignore_ascii_case("tcp");
                let transport_label = if is_tcp { "tcp" } else { "ssh_stdio" }.to_string();
                let effective_port = if cfg.port == 0 {
                    if is_tcp { 14900 } else { 22 }
                } else {
                    cfg.port
                };
                let init_w = cfg.options.rdp_width.clamp(800, 3840);
                let init_h = cfg.options.rdp_height.clamp(600, 2160);
                let fps = cfg.options.fdp_fps.clamp(5, proto_fdp::FDP_MAX_FPS);
                let quality = cfg.options.fdp_quality.clamp(10, 100);
                let proxy_password = self.resolve_proxy_password(cfg);

                let transport = if is_tcp {
                    let auth_token = cred.and_then(|c| c.secret.clone()).filter(|s| !s.is_empty());
                    FdpTransport::Tcp {
                        host: cfg.host.clone(),
                        port: effective_port,
                        auth_token,
                        proxy_type: cfg.options.proxy_type,
                        proxy_host: cfg.options.proxy_host.clone(),
                        proxy_port: cfg.options.proxy_port,
                        proxy_username: cfg.options.proxy_username.clone(),
                        proxy_password,
                    }
                } else {
                    let mut ssh_cfg = cfg.clone();
                    ssh_cfg.port = effective_port;
                    let target = SshConnectTarget {
                        config: ssh_cfg,
                        credential: cred,
                        proxy_password,
                    };
                    let jump_chain = self.resolve_jump_chain(cfg);
                    FdpTransport::SshStdio {
                        target,
                        jump_chain,
                        backend: cfg.options.fdp_backend.clone(),
                        geometry: (init_w, init_h),
                        remote_bin: cfg.options.fdp_remote_bin.clone(),
                        local_bin_upload: cfg.options.fdp_local_bin.clone(),
                        fps,
                        quality,
                        prefer_zstd: cfg.options.fdp_prefer_zstd,
                    }
                };

                // Per FDP v1 spec, initial_width/height = 0 preserves the server's native desktop
                // resolution! Only send an explicit initial size when requesting a virtual session
                // so we never mutate a physical Linux monitor's XRandR CRTC during handshake.
                let want_virtual = cfg.options.fdp_backend.eq_ignore_ascii_case("virtual");
                let fdp_cfg = FdpConnectConfig {
                    client_name: format!("FerrumTerm/{}", env!("CARGO_PKG_VERSION")),
                    transport,
                    preferred_fps: fps,
                    preferred_quality: quality,
                    initial_width: if want_virtual { init_w } else { 0 },
                    initial_height: if want_virtual { init_h } else { 0 },
                };

                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let vis = self.visibility.clone();
                let throttle = Arc::new(FdpStreamThrottle::new(fps, quality, true));
                let throttle_bg = Arc::clone(&throttle);
                self.rt.spawn(async move {
                    let (fdp_tx, mut fdp_rx) = tokio_mpsc::channel::<FdpClientEvent>(64);
                    let ev_f = ev_tx.clone();
                    let ctx_f = ctx.clone();
                    let vis_f = vis.clone();
                    let throttle_pump = Arc::clone(&throttle_bg);
                    tokio::spawn(async move {
                        let mut frame_pacer = StreamRepaintPacer::default();
                        let mut stats_pacer = StreamRepaintPacer::default();
                        let mut hidden_since: Option<Instant> = None;
                        while let Some(first) = fdp_rx.recv().await {
                            // Take everything queued so far together. The UI shows one frame per
                            // pass, so when several have piled up (slow repaint, hidden window)
                            // forwarding all of them would queue latency for nothing.
                            let mut batch = vec![first];
                            while let Ok(next) = fdp_rx.try_recv() {
                                batch.push(next);
                            }
                            let mut has_lifecycle = false;
                            let mut has_visual = false;
                            let mut has_cursor = false;
                            let mut has_stats = false;
                            for ev in newest_video_only(batch) {
                                match &ev {
                                    FdpClientEvent::Connected(_)
                                    | FdpClientEvent::Topology(_)
                                    | FdpClientEvent::Notice { .. } => has_lifecycle = true,
                                    FdpClientEvent::VideoFrame { .. }
                                    | FdpClientEvent::TileBatch { .. } => has_visual = true,
                                    FdpClientEvent::Cursor(_) => has_cursor = true,
                                    FdpClientEvent::Stats(_) => has_stats = true,
                                    FdpClientEvent::ClipboardText(_) => {}
                                }
                                let _ = ev_f.send(fdp_app_event(id, ev));
                            }

                            let visible = vis_f.is_tab_visible(id);
                            if visible {
                                hidden_since = None;
                                throttle_pump.restore_if_throttled();
                            } else {
                                let since = *hidden_since.get_or_insert_with(Instant::now);
                                if since.elapsed() >= Duration::from_millis(1500) {
                                    throttle_pump.throttle_if_needed();
                                }
                            }

                            if has_lifecycle && !vis_f.is_minimized() {
                                ctx_f.request_repaint();
                            } else if visible {
                                let fg = vis_f.is_foreground();
                                if has_visual {
                                    let min_interval = if fg {
                                        let target = throttle_pump
                                            .target_fps
                                            .load(Ordering::Relaxed)
                                            .clamp(30, proto_fdp::FDP_MAX_FPS);
                                        Duration::from_micros(1_000_000 / u64::from(target))
                                    } else {
                                        // Cap unfocused multi-monitor repaints to 30 FPS so a
                                        // background remote never steals GPU from foreground games.
                                        Duration::from_millis(33)
                                    };
                                    frame_pacer.wake_paced(&ctx_f, min_interval);
                                } else if has_cursor && fg {
                                    frame_pacer.wake_paced(&ctx_f, Duration::from_millis(8));
                                } else if has_stats && fg {
                                    stats_pacer.wake_paced(&ctx_f, Duration::from_millis(1000));
                                }
                            }
                        }
                    });

                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match FdpSessionHandle::connect(
                        fdp_cfg,
                        fdp_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(handle) => {
                            throttle_bg.set_sender(handle.command_sender());
                            let (dw, dh) = handle
                                .server_hello
                                .displays
                                .iter()
                                .find(|d| d.is_primary)
                                .or_else(|| handle.server_hello.displays.first())
                                .map(|d| (d.width.max(320), d.height.max(240)))
                                .unwrap_or((init_w, init_h));
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::FerrumDesk(Arc::new(handle)),
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                initial_cwd: None,
                                desktop_size: Some((dw, dh)),
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::FerrumDesk,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: None,
                    rdp: Some(RdpUiState {
                        engine: format!("fdp_{transport_label}"),
                        host: cfg.host.clone(),
                        port: effective_port,
                        username: cfg.username.clone().unwrap_or_default(),
                        domain: None,
                        detached: false,
                        bar_hidden: false,
                        auto_fit: want_virtual,
                        zoom_percent: 100,
                        desktop_w: init_w as u32,
                        desktop_h: init_h as u32,
                        desktop_scale: 100,
                        keyboard_hook_mode: 0,
                        last_modifiers: egui::Modifiers::NONE,
                        last_rect_phys: (0, 0, 0, 0),
                        last_monitor_dpi: 96,
                        last_move_gen: 0,
                        pending_fit_at: None,
                        initial_fit_done: true,
                        connected_at: std::time::Instant::now(),
                        last_mouse_sent: std::time::Instant::now(),
                    }),
                    fdp: Some(FdpUiState {
                        transport: transport_label,
                        backend_name: cfg.options.fdp_backend.clone(),
                        desktop_env: String::new(),
                        display_server: String::new(),
                        hostname: cfg.host.clone(),
                        os_pretty_name: String::new(),
                        displays: Vec::new(),
                        active_display_id: 0,
                        supports_dynamic_resize: want_virtual,
                        is_virtual_session: want_virtual,
                        target_fps: fps,
                        quality,
                        lossless_text: true,
                        stats_fps_x10: 0,
                        stats_kbps: 0,
                        stats_capture_us: 0,
                        stats_encode_us: 0,
                        stats_dirty_pct: 0,
                        stats_encoder: String::new(),
                        cursor_visible: false,
                        cursor_pos: (0, 0),
                        cursor_hotspot: (0, 0),
                        cursor_size: (0, 0),
                        cursor_rgba: Vec::new(),
                        cursor_dirty: false,
                        cursor_tex: None,
                        last_pane_phys: (0, 0),
                        last_pointer_xy: None,
                        pending_resize_at: None,
                        last_remote_clipboard: String::new(),
                        show_diag_drawer: false,
                        all_black_frames: 0,
                        server_notices: Vec::new(),
                        throttle,
                        hidden_since: None,
                    }),
                    gfx: Some(GraphicalFramebuffer::new(init_w, init_h)),
                    editor: None,
                }))
            }

            ProtocolKind::Vnc => {
                let id = Uuid::new_v4();
                let host = cfg.host.clone();
                let port = if cfg.port == 0 { 5900 } else { cfg.port };
                let password = cred.and_then(|c| c.secret.clone());
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let vis = self.visibility.clone();

                self.rt.spawn(async move {
                    let (frame_tx, mut frame_rx) = tokio_mpsc::channel::<GfxRectUpdate>(32);
                    let ev_f = ev_tx.clone();
                    let ctx_f = ctx.clone();
                    let vis_f = vis.clone();
                    tokio::spawn(async move {
                        let mut pacer = StreamRepaintPacer::default();
                        while let Some(first) = frame_rx.recv().await {
                            let _ = ev_f.send(AppEvent::GfxFrame {
                                runtime_id: id,
                                rect: first,
                            });
                            while let Ok(rect) = frame_rx.try_recv() {
                                let _ = ev_f.send(AppEvent::GfxFrame {
                                    runtime_id: id,
                                    rect,
                                });
                            }
                            if vis_f.is_tab_visible(id) {
                                let interval = if vis_f.is_foreground() {
                                    Duration::from_millis(16)
                                } else {
                                    Duration::from_millis(33)
                                };
                                pacer.wake_paced(&ctx_f, interval);
                            }
                        }
                    });
                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match VncSessionHandle::connect(
                        &host,
                        port,
                        password,
                        frame_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(h) => {
                            let dw = h.desktop_width;
                            let dh = h.desktop_height;
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::Vnc(Arc::new(h)),
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                initial_cwd: None,
                                desktop_size: Some((dw, dh)),
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Vnc,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: None,
                    rdp: Some(RdpUiState {
                        engine: "vnc".to_string(),
                        host: cfg.host.clone(),
                        port,
                        username: String::new(),
                        domain: None,
                        detached: false,
                        bar_hidden: false,
                        auto_fit: true,
                        zoom_percent: 100,
                        desktop_w: 1024,
                        desktop_h: 768,
                        desktop_scale: 100,
                        keyboard_hook_mode: 0,
                        last_modifiers: egui::Modifiers::NONE,
                        last_rect_phys: (0, 0, 0, 0),
                        last_monitor_dpi: 96,
                        last_move_gen: 0,
                        pending_fit_at: None,
                        initial_fit_done: true,
                        connected_at: std::time::Instant::now(),
                        last_mouse_sent: std::time::Instant::now(),
                    }),
                    fdp: None,
                    gfx: Some(GraphicalFramebuffer::new(1024, 768)),
                    editor: None,
                }))
            }

            ProtocolKind::Browser => {
                if let Some(url) = cfg.options.browser_url.as_deref().filter(|s| !s.is_empty()) {
                    let _ = std::process::Command::new("cmd")
                        .args(["/C", "start", "", url])
                        .spawn();
                }
                Ok(None)
            }
        }
    }

    pub fn write_terminal(&self, tab: &RuntimeTab, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        match &tab.backend {
            SessionBackend::Pty(h) => {
                if let Ok(guard) = h.lock() {
                    let _ = guard.write(&data);
                }
            }
            SessionBackend::Ssh(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let guard = h.read().await;
                    let _ = guard.write(data).await;
                });
            }
            SessionBackend::Telnet(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let _ = h.write(data).await;
                });
            }
            SessionBackend::Serial(h) => {
                let _ = h.write(&data);
            }
            _ => {}
        }
    }

    pub fn resize_terminal(&self, tab: &RuntimeTab, cols: u16, rows: u16) {
        match &tab.backend {
            SessionBackend::Pty(h) => {
                if let Ok(guard) = h.lock() {
                    let _ = guard.resize(cols, rows);
                }
            }
            SessionBackend::Ssh(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let guard = h.read().await;
                    let _ = guard.resize(cols, rows).await;
                });
            }
            SessionBackend::Telnet(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let _ = h.resize(cols, rows).await;
                });
            }
            _ => {}
        }
    }

    pub fn send_ironrdp_input(&self, tab: &RuntimeTab, cmd: RdpInputCmd) {
        if let SessionBackend::RdpIron(h) = &tab.backend {
            let h = h.clone();
            self.rt.spawn(async move {
                h.send_input(cmd).await;
            });
        }
    }

    pub fn send_vnc_input(&self, tab: &RuntimeTab, cmd: VncInputCmd) {
        if let SessionBackend::Vnc(h) = &tab.backend {
            let h = h.clone();
            self.rt.spawn(async move {
                h.send_input(cmd).await;
            });
        }
    }

    pub fn send_fdp_input(&self, tab: &RuntimeTab, cmd: FdpInputCmd) {
        if let SessionBackend::FerrumDesk(h) = &tab.backend {
            h.try_send(cmd);
        }
    }

    pub fn close_tab(&self, tab: &RuntimeTab) {
        match &tab.backend {
            SessionBackend::Pty(h) => {
                if let Ok(mut guard) = h.lock() {
                    guard.close();
                }
            }
            SessionBackend::Ssh(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let mut guard = h.write().await;
                    guard.close().await;
                });
            }
            SessionBackend::Telnet(h) => h.close(),
            SessionBackend::Serial(h) => h.close(),
            SessionBackend::RdpNative => {
                #[cfg(windows)]
                proto_rdp::native_win::destroy_on_ui_thread(tab.id);
            }
            SessionBackend::RdpIron(h) => h.close(),
            SessionBackend::FerrumDesk(h) => h.close(),
            SessionBackend::Vnc(h) => h.close(),
            SessionBackend::Connecting => {}
        }
    }

    pub fn run_macro(&self, macro_def: &MacroDef, targets: Vec<&RuntimeTab>) {
        let steps = macro_def.steps.clone();
        // Capture lightweight write closures per backend
        let mut pty_targets = Vec::new();
        let mut ssh_targets = Vec::new();
        let mut telnet_targets = Vec::new();
        let mut serial_targets = Vec::new();

        for t in targets {
            match &t.backend {
                SessionBackend::Pty(h) => pty_targets.push(h.clone()),
                SessionBackend::Ssh(h) => ssh_targets.push(h.clone()),
                SessionBackend::Telnet(h) => telnet_targets.push(h.clone()),
                SessionBackend::Serial(h) => serial_targets.push(h.clone()),
                _ => {}
            }
        }

        self.rt.spawn(async move {
            for step in steps {
                match step {
                    MacroStep::DelayMs { ms } => {
                        tokio::time::sleep(std::time::Duration::from_millis(ms.min(60_000))).await;
                    }
                    MacroStep::SendText { text } => {
                        let bytes = text.into_bytes();
                        for h in &pty_targets {
                            if let Ok(g) = h.lock() {
                                let _ = g.write(&bytes);
                            }
                        }
                        for h in &ssh_targets {
                            let g = h.read().await;
                            let _ = g.write(bytes.clone()).await;
                        }
                        for h in &telnet_targets {
                            let _ = h.write(bytes.clone()).await;
                        }
                        for h in &serial_targets {
                            let _ = h.write(&bytes);
                        }
                    }
                    MacroStep::SendLine { text } => {
                        let mut bytes = text.into_bytes();
                        bytes.push(b'\r');
                        for h in &pty_targets {
                            if let Ok(g) = h.lock() {
                                let _ = g.write(&bytes);
                            }
                        }
                        for h in &ssh_targets {
                            let g = h.read().await;
                            let _ = g.write(bytes.clone()).await;
                        }
                        for h in &telnet_targets {
                            let _ = h.write(bytes.clone()).await;
                        }
                        for h in &serial_targets {
                            let _ = h.write(&bytes);
                        }
                    }
                }
            }
        });
    }

    // --- Async SFTP operations ---

    pub fn sftp_list(&self, tab: &RuntimeTab, path: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_list_dir(&path)
                .await
                .map(|mut list| {
                    list.sort_by(|a, b| {
                        b.is_dir
                            .cmp(&a.is_dir)
                            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    });
                    list
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpListed {
                runtime_id: id,
                path,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_read_text(&self, tab: &RuntimeTab, remote_path: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_read_text(&remote_path)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpFileLoaded {
                ssh_runtime_id: id,
                remote_path,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_write_text(
        &self,
        ssh_tab: &RuntimeTab,
        editor_tab_id: Uuid,
        remote_path: String,
        content: String,
    ) {
        let SessionBackend::Ssh(h) = &ssh_tab.backend else {
            self.emit_toast(ToastLevel::Error, "关联的 SSH 会话已断开，无法保存");
            return;
        };
        let h = h.clone();
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_write_text(&remote_path, &content)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpFileSaved {
                editor_tab_id,
                saved_content: content,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_upload(&self, tab: &RuntimeTab, local_path: String, remote_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let fname = Path::new(&local_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("upload.bin")
            .to_string();
        let remote_path = if remote_dir == "/" {
            format!("/{fname}")
        } else {
            format!("{}/{fname}", remote_dir.trim_end_matches('/'))
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_upload_file(&local_path, &remote_path)
                .await
                .map(|n| format!("上传完成: {fname} ({} B)", n))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: remote_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_download(&self, tab: &RuntimeTab, remote_path: String, local_path: String, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_download_file(&remote_path, &local_path)
                .await
                .map(|n| format!("下载完成: {} ({} B)", local_path, n))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_mkdir(&self, tab: &RuntimeTab, full_path: String, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_mkdir(&full_path)
                .await
                .map(|_| format!("已创建目录: {full_path}"))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_delete(&self, tab: &RuntimeTab, full_path: String, is_dir: bool, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_delete(&full_path, is_dir)
                .await
                .map(|_| format!("已删除: {full_path}"))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_rename(&self, tab: &RuntimeTab, old_path: String, new_path: String, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_rename(&old_path, &new_path)
                .await
                .map(|_| format!("已重命名为: {new_path}"))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_chmod(&self, tab: &RuntimeTab, path: String, mode: u32, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_chmod(&path, mode)
                .await
                .map(|_| format!("已修改权限 {:o}: {path}", mode))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    // --- Tunnels ---

    pub fn start_tunnel(&self, rule: TunnelRule) {
        let Ok(Some(sess)) = self.vault.get_session(&rule.session_id) else {
            self.emit_toast(ToastLevel::Error, "找不到隧道关联的 SSH 会话");
            return;
        };
        let cred = sess
            .credential_id
            .as_deref()
            .and_then(|cid| self.vault.resolve_credential(cid).ok().flatten());
        let proxy_password = self.resolve_proxy_password(&sess);
        let target = SshConnectTarget {
            config: sess.clone(),
            credential: cred,
            proxy_password,
        };
        let jump_chain = self.resolve_jump_chain(&sess);
        let rule_id = rule.id.clone();
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();

        self.rt.spawn(async move {
            let res = SshTunnelHandle::start(rule, target, jump_chain)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::TunnelStarted {
                rule_id,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn stop_tunnel(&mut self, rule_id: &str) {
        if let Some(mut h) = self.active_tunnels.remove(rule_id) {
            h.stop();
        }
    }

    pub fn tunnel_statuses(&self) -> HashMap<String, TunnelRuntimeStatus> {
        self.active_tunnels
            .iter()
            .map(|(k, v)| (k.clone(), v.status()))
            .collect()
    }

    // --- Net Tools ---

    pub fn run_port_scan(&self, host: String, ports: Vec<u16>, timeout_ms: u64) {
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let results = net_tools::scan_tcp_ports(&host, ports, timeout_ms).await;
            let _ = tx.send(AppEvent::PortScanFinished { results });
            ctx.request_repaint();
        });
    }

    pub fn start_http_server(&self, bind_host: String, port: u16, root_dir: PathBuf) {
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let res = BuiltinHttpServer::start(&bind_host, port, root_dir)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::HttpServerChanged { result: res });
            ctx.request_repaint();
        });
    }

    pub fn stop_http_server(&mut self) {
        if let Some(mut srv) = self.http_server.take() {
            srv.stop();
        }
    }

    pub fn http_status(&self) -> DaemonStatus {
        match &self.http_server {
            Some(s) => DaemonStatus {
                name: "HTTP Server".to_string(),
                running: true,
                bind_addr: s.bind_addr.clone(),
                root_dir: s.root_dir.to_string_lossy().to_string(),
            },
            None => DaemonStatus {
                name: "HTTP Server".to_string(),
                running: false,
                bind_addr: String::new(),
                root_dir: String::new(),
            },
        }
    }

    pub fn generate_keypair(&self, algo: &str, comment: &str) -> Result<GeneratedKeyPair> {
        net_tools::generate_ssh_keypair(algo, comment)
    }

    fn resolve_proxy_password(&self, cfg: &SessionConfig) -> Option<String> {
        cfg.options
            .proxy_credential_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|cid| self.vault.resolve_credential(cid).ok().flatten())
            .and_then(|c| c.secret.clone())
    }

    // --- JumpHost Resolution ---

    fn resolve_jump_chain(&self, cfg: &SessionConfig) -> Vec<SshConnectTarget> {
        let mut chain = Vec::new();
        let mut current = cfg.jump_host_id.clone();
        let mut visited = std::collections::HashSet::new();
        visited.insert(cfg.id.clone());

        while let Some(jid) = current {
            if jid.is_empty() || !visited.insert(jid.clone()) || chain.len() >= 5 {
                break;
            }
            if let Ok(Some(j_sess)) = self.vault.get_session(&jid) {
                let cred = j_sess
                    .credential_id
                    .as_deref()
                    .and_then(|cid| self.vault.resolve_credential(cid).ok().flatten());
                let proxy_password = self.resolve_proxy_password(&j_sess);
                current = j_sess.jump_host_id.clone();
                chain.push(SshConnectTarget {
                    config: j_sess,
                    credential: cred,
                    proxy_password,
                });
            } else {
                break;
            }
        }
        chain
    }

    // --- Save Updated RDP Password to Vault ---

    pub fn persist_rdp_password(
        &self,
        session_id: Option<&str>,
        title: &str,
        username: &str,
        password: &str,
    ) -> Result<()> {
        let Some(sid) = session_id else {
            return Ok(());
        };
        let Some(mut sess) = self.vault.get_session(sid)? else {
            return Ok(());
        };
        if !username.trim().is_empty() {
            sess.username = Some(username.trim().to_string());
        }
        let cred = self.vault.save_credential(CredentialInput {
            id: sess.credential_id.clone(),
            name: format!("RDP: {title}"),
            auth_type: AuthKind::Password,
            username: username.trim().to_string(),
            secret: Some(password.to_string()),
            key_path: None,
        })?;
        sess.credential_id = Some(cred.id);
        self.vault.save_session(sess)?;
        Ok(())
    }

    pub fn shutdown_all(&mut self, tabs: &[RuntimeTab]) {
        for tab in tabs {
            self.close_tab(tab);
        }
        for (_, mut tun) in self.active_tunnels.drain() {
            tun.stop();
        }
        self.stop_http_server();
        self.x11.stop();
    }
}

/// Parses a Quick Connect string such as `root@192.168.1.10:2222`, `rdp://Admin@10.0.0.5`,
/// `fdp://10.0.0.9:14900`, `fdp+ssh://ubuntu@10.0.0.9`, etc.
pub fn parse_quick_connect(input: &str, fallback_proto: ProtocolKind) -> Option<SessionConfig> {
    let raw = input.trim();
    if raw.is_empty() {
        return None;
    }

    let mut explicit_fdp_transport: Option<&'static str> = None;
    let (protocol, rest) = if let Some(r) = raw.strip_prefix("ssh://") {
        (ProtocolKind::Ssh, r)
    } else if let Some(r) = raw.strip_prefix("rdp://") {
        (ProtocolKind::Rdp, r)
    } else if let Some(r) = raw.strip_prefix("fdp+ssh://") {
        explicit_fdp_transport = Some("ssh_stdio");
        (ProtocolKind::FerrumDesk, r)
    } else if let Some(r) = raw.strip_prefix("fdp://") {
        explicit_fdp_transport = Some("tcp");
        (ProtocolKind::FerrumDesk, r)
    } else if let Some(r) = raw.strip_prefix("vnc://") {
        (ProtocolKind::Vnc, r)
    } else if let Some(r) = raw.strip_prefix("telnet://") {
        (ProtocolKind::Telnet, r)
    } else {
        (fallback_proto, raw)
    };

    let (username, host_port) = match rest.rsplit_once('@') {
        Some((u, hp)) => (Some(u.trim().to_string()).filter(|s| !s.is_empty()), hp.trim()),
        None => (None, rest.trim()),
    };

    let fdp_transport = if protocol == ProtocolKind::FerrumDesk {
        explicit_fdp_transport.unwrap_or_else(|| {
            if username.is_some() {
                "ssh_stdio"
            } else {
                "tcp"
            }
        })
    } else {
        "ssh_stdio"
    };

    let default_port = if protocol == ProtocolKind::FerrumDesk && fdp_transport == "ssh_stdio" {
        22
    } else {
        protocol.default_port()
    };

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.trim().to_string(), p.parse::<u16>().unwrap()),
        _ => (host_port.to_string(), default_port),
    };

    if host.is_empty() {
        return None;
    }

    let mut opts = SessionOptions::default();
    if protocol == ProtocolKind::Rdp {
        opts.rdp_engine = "native_embed".to_string();
    } else if protocol == ProtocolKind::FerrumDesk {
        opts.fdp_transport = fdp_transport.to_string();
    }

    Some(SessionConfig {
        id: String::new(),
        folder_id: None,
        name: format!("{} ({})", host, match protocol {
            ProtocolKind::Ssh => "SSH",
            ProtocolKind::Rdp => "RDP",
            ProtocolKind::FerrumDesk => "FerrumDesk",
            ProtocolKind::Vnc => "VNC",
            ProtocolKind::Telnet => "Telnet",
            _ => "Quick",
        }),
        protocol,
        host,
        port,
        username,
        credential_id: None,
        jump_host_id: None,
        startup_macro_id: None,
        options: opts,
        last_connected_at: None,
    })
}

pub fn list_credentials_safe(vault: &VaultStore) -> Vec<CredentialMeta> {
    vault.list_credentials().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto_fdp::FdpFramePool;
    use std::num::NonZeroU32;

    #[test]
    fn quick_connect_parses_ssh_rdp_and_ferrumdesk() {
        let ssh = parse_quick_connect("admin@10.0.0.8:2222", ProtocolKind::Ssh).unwrap();
        assert_eq!(ssh.protocol, ProtocolKind::Ssh);
        assert_eq!(ssh.username.as_deref(), Some("admin"));
        assert_eq!(ssh.host, "10.0.0.8");
        assert_eq!(ssh.port, 2222);

        let rdp = parse_quick_connect("rdp://Administrator@192.168.1.50", ProtocolKind::Ssh).unwrap();
        assert_eq!(rdp.protocol, ProtocolKind::Rdp);
        assert_eq!(rdp.username.as_deref(), Some("Administrator"));
        assert_eq!(rdp.host, "192.168.1.50");
        assert_eq!(rdp.port, 3389);
        assert_eq!(rdp.options.rdp_engine, "native_embed");

        let fdp_tcp = parse_quick_connect("fdp://10.0.0.9", ProtocolKind::Ssh).unwrap();
        assert_eq!(fdp_tcp.protocol, ProtocolKind::FerrumDesk);
        assert_eq!(fdp_tcp.host, "10.0.0.9");
        assert_eq!(fdp_tcp.port, 14900);
        assert_eq!(fdp_tcp.options.fdp_transport, "tcp");

        let fdp_ssh = parse_quick_connect("fdp+ssh://ubuntu@10.0.0.9:2222", ProtocolKind::Ssh).unwrap();
        assert_eq!(fdp_ssh.protocol, ProtocolKind::FerrumDesk);
        assert_eq!(fdp_ssh.username.as_deref(), Some("ubuntu"));
        assert_eq!(fdp_ssh.host, "10.0.0.9");
        assert_eq!(fdp_ssh.port, 2222);
        assert_eq!(fdp_ssh.options.fdp_transport, "ssh_stdio");

        let fdp_fallback = parse_quick_connect("alice@10.0.0.10", ProtocolKind::FerrumDesk).unwrap();
        assert_eq!(fdp_fallback.protocol, ProtocolKind::FerrumDesk);
        assert_eq!(fdp_fallback.port, 22);
        assert_eq!(fdp_fallback.options.fdp_transport, "ssh_stdio");
    }

    fn pooled_frame(pixels: &[u8]) -> FdpFrame {
        Arc::new(FdpFramePool::default()).frame(pixels.to_vec())
    }

    /// A tab's first video texture: `id` is what egui paints it under, `native` the GL handle.
    fn fake_texture(id: u32) -> (egui::TextureId, glow::Texture) {
        (
            egui::TextureId::User(u64::from(id)),
            glow::NativeTexture(NonZeroU32::new(id).unwrap()),
        )
    }

    #[test]
    fn a_video_frame_sets_the_desktop_size_and_keeps_the_texture() {
        let mut gfx = GraphicalFramebuffer::new(1920, 1080);
        gfx.video_slots[0] = Some(VideoSlot {
            texture: VideoTexturePool::default()
                .acquire(1920, 1080, &mut |_, _| Some(fake_texture(1)))
                .unwrap(),
            dirty: SlotDirty::Clean,
        });

        gfx.set_video_frame(2560, 1440, pooled_frame(&[1; 2560 * 1440 * 4]), None);
        assert_eq!((gfx.width, gfx.height), (2560, 1440), "the frame is the desktop");
        assert_eq!(gfx.rgba.len(), 2560 * 1440 * 4, "tile framebuffer follows");
        assert_eq!(gfx.active_video().map(VideoTexture::id), Some(fake_texture(1).0));

        // A frame of the same size replaces one that has not been uploaded yet, preserving full dirty.
        gfx.set_video_frame(
            2560,
            1440,
            pooled_frame(&[2; 2560 * 1440 * 4]),
            Some(VideoDirtyRect {
                x: 10,
                y: 10,
                width: 32,
                height: 32,
            }),
        );
        assert_eq!(gfx.pending_video.as_ref().unwrap().frame.pixels()[0], 2);
        assert!(
            gfx.pending_video.as_ref().unwrap().dirty_rect.is_none(),
            "replacing a pending full frame must keep dirty_rect = None"
        );
        assert!(!gfx.show_video, "nothing is on screen before the upload");

        // A sizeless frame cannot be shown and is discarded.
        gfx.set_video_frame(0, 0, pooled_frame(&[]), None);
        assert_eq!(gfx.pending_video.as_ref().unwrap().frame.pixels()[0], 2);
    }

    #[test]
    fn slot_dirty_keeps_disjoint_small_rects_separate_and_collapses_large_areas() {
        let mut dirty = SlotDirty::Clean;
        dirty.mark(Some(VideoDirtyRect {
            x: 0,
            y: 0,
            width: 32,
            height: 32,
        }));
        dirty.mark(Some(VideoDirtyRect {
            x: 3800,
            y: 2100,
            width: 32,
            height: 32,
        }));
        let rects = dirty.upload_rects(3840, 2160);
        assert_eq!(
            rects.len(),
            2,
            "two tiny distant updates must not inflate into a full 4K upload"
        );

        // Overlapping updates merge cleanly.
        dirty.mark(Some(VideoDirtyRect {
            x: 16,
            y: 16,
            width: 32,
            height: 32,
        }));
        let rects = dirty.upload_rects(3840, 2160);
        assert_eq!(rects.len(), 2);

        // Area >= 75% collapses to a single full-frame upload.
        dirty.mark(Some(VideoDirtyRect {
            x: 0,
            y: 0,
            width: 3600,
            height: 2000,
        }));
        let rects = dirty.upload_rects(3840, 2160);
        assert_eq!(rects, vec![VideoDirtyRect::full(3840, 2160)]);
    }

    #[test]
    fn tiles_take_the_screen_back_from_video() {
        let mut gfx = GraphicalFramebuffer::new(64, 64);
        gfx.show_video = true;
        let tile = FdpTileRect {
            display_id: 0,
            x: 0,
            y: 0,
            width: 32,
            height: 32,
            desktop_w: 64,
            desktop_h: 64,
            rgba: vec![255; 32 * 32 * 4],
        };
        gfx.apply_fdp_tiles(64, 64, &[tile]);
        assert!(!gfx.show_video);
        assert!(gfx.dirty);
    }

    #[test]
    fn without_gl_a_video_frame_goes_through_the_tile_framebuffer() {
        let mut gfx = GraphicalFramebuffer::new(64, 64);
        let pixels: Vec<u8> = (0..64 * 64 * 4).map(|i| i as u8).collect();
        gfx.set_video_frame(64, 64, pooled_frame(&pixels), None);
        gfx.blit_pending_video();
        assert!(gfx.pending_video.is_none());
        assert_eq!(gfx.rgba, pixels);
        assert!(gfx.dirty && gfx.full_dirty);
        assert!(!gfx.show_video);

        // One whose size was never adopted would not fit and is dropped instead of panicking.
        gfx.set_video_frame(64, 64, pooled_frame(&[9; 16]), None);
        gfx.blit_pending_video();
        assert!(gfx.pending_video.is_none());
        assert_eq!(gfx.rgba, pixels);
    }

    #[test]
    fn closed_video_textures_are_reused_by_the_next_tab() {
        let pool = VideoTexturePool::default();
        let registered = std::cell::RefCell::new(Vec::new());
        let mut register = |width: u16, height: u16| {
            registered.borrow_mut().push((width, height));
            Some(fake_texture(u32::try_from(registered.borrow().len()).unwrap()))
        };

        let first = pool.acquire(1920, 1080, &mut register).unwrap();
        // Two tabs at once each need their own texture.
        let second = pool.acquire(3840, 2160, &mut register).unwrap();
        assert_eq!(*registered.borrow(), [(1920, 1080), (3840, 2160)]);

        // After the 1080p tab closes, a 4K tab cannot use its texture and gets a new one, but
        // the idle 1080p texture must stay available: it is not discarded with the request.
        drop(first);
        let third = pool.acquire(3840, 2160, &mut register).unwrap();
        assert_eq!(registered.borrow().len(), 3);

        // The smallest idle texture that fits wins, so a 1080p tab is not handed a 4K one while
        // an idle 1080p one exists.
        drop(second);
        let fourth = pool.acquire(1920, 1080, &mut register).unwrap();
        assert_eq!(fourth.id(), fake_texture(1).0);
        assert_eq!(registered.borrow().len(), 3, "no texture was created");

        // With nothing of its own size left, the next 1080p tab takes the idle 4K texture.
        drop(third);
        let fifth = pool.acquire(1920, 1080, &mut register).unwrap();
        assert!(fifth.fits(3840, 2160));
        assert_eq!(registered.borrow().len(), 3);

        // A driver that refuses a texture is reported as `None`, never as a made-up handle, and
        // such a request leaves the idle ones in place.
        drop(fourth);
        assert!(pool.acquire(7680, 4320, &mut |_width, _height| None).is_none());
        let sixth = pool.acquire(1920, 1080, &mut register).unwrap();
        assert_eq!(sixth.id(), fake_texture(1).0);
        assert_eq!(registered.borrow().len(), 3);
    }

    #[test]
    fn a_smaller_frame_is_sampled_from_the_top_left_of_its_texture() {
        let texture = VideoTexturePool::default()
            .acquire(200, 100, &mut |_, _| Some(fake_texture(1)))
            .unwrap();
        let uv = texture.uv_rect(200, 100);
        assert_eq!((uv.min.x, uv.min.y, uv.max.x, uv.max.y), (0.0, 0.0, 1.0, 1.0));

        let uv = texture.uv_rect(100, 50);
        assert_eq!((uv.min.x, uv.min.y, uv.max.x, uv.max.y), (0.0, 0.0, 0.5, 0.5));
    }
}

/// Exercises the real GL calls on this machine's driver. It needs a window and a context, so it
/// is left out of the default run: `cargo test -p ferrumterm-app gl_upload -- --ignored`.
#[cfg(all(test, windows))]
mod gl_upload_tests {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    struct WndClassEx {
        size: u32,
        style: u32,
        wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        class_extra: i32,
        window_extra: i32,
        instance: *mut c_void,
        icon: *mut c_void,
        cursor: *mut c_void,
        background: *mut c_void,
        menu_name: *const u8,
        class_name: *const u8,
        icon_small: *mut c_void,
    }

    #[repr(C)]
    struct PixelFormatDescriptor {
        size: u16,
        version: u16,
        flags: u32,
        pixel_type: u8,
        color_bits: u8,
        red_bits: u8,
        red_shift: u8,
        green_bits: u8,
        green_shift: u8,
        blue_bits: u8,
        blue_shift: u8,
        alpha_bits: u8,
        alpha_shift: u8,
        accum_bits: u8,
        accum_red: u8,
        accum_green: u8,
        accum_blue: u8,
        accum_alpha: u8,
        depth_bits: u8,
        stencil_bits: u8,
        aux_buffers: u8,
        layer_type: u8,
        reserved: u8,
        layer_mask: u32,
        visible_mask: u32,
        damage_mask: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleA(name: *const u8) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExA(class: *const WndClassEx) -> u16;
        fn CreateWindowExA(
            ex_style: u32,
            class: *const u8,
            name: *const u8,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: *mut c_void,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> *mut c_void;
        fn DefWindowProcA(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn DestroyWindow(hwnd: *mut c_void) -> i32;
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn ChoosePixelFormat(hdc: *mut c_void, descriptor: *const PixelFormatDescriptor) -> i32;
        fn SetPixelFormat(
            hdc: *mut c_void,
            format: i32,
            descriptor: *const PixelFormatDescriptor,
        ) -> i32;
    }

    #[link(name = "opengl32")]
    extern "system" {
        fn wglCreateContext(hdc: *mut c_void) -> *mut c_void;
        fn wglMakeCurrent(hdc: *mut c_void, context: *mut c_void) -> i32;
        fn wglDeleteContext(context: *mut c_void) -> i32;
        fn wglGetProcAddress(name: *const u8) -> *mut c_void;
    }

    unsafe extern "system" fn wnd_proc(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize {
        DefWindowProcA(hwnd, msg, wparam, lparam)
    }

    /// A current OpenGL context over a hidden window. Every texture call the app makes exists
    /// since OpenGL 1.1, so a plain WGL context is enough to run them for real.
    struct LegacyGl {
        context: glow::Context,
        hwnd: *mut c_void,
        hdc: *mut c_void,
        hglrc: *mut c_void,
    }

    impl LegacyGl {
        fn new() -> Self {
            // SAFETY: a standard window / pixel format / context sequence; every handle is
            // checked, and what was created is released in `Drop`.
            unsafe {
                const CLASS: &[u8] = b"ferrumterm_gl_upload_test\0";
                let instance = GetModuleHandleA(c"kernel32.dll".as_ptr() as *const u8);
                let class = WndClassEx {
                    size: u32::try_from(std::mem::size_of::<WndClassEx>()).unwrap(),
                    style: 0,
                    wnd_proc,
                    class_extra: 0,
                    window_extra: 0,
                    instance,
                    icon: std::ptr::null_mut(),
                    cursor: std::ptr::null_mut(),
                    background: std::ptr::null_mut(),
                    menu_name: std::ptr::null(),
                    class_name: CLASS.as_ptr(),
                    icon_small: std::ptr::null_mut(),
                };
                // Window classes are per process, so a second context in the same test run finds
                // the class already there.
                if RegisterClassExA(&class) == 0 {
                    assert_eq!(GetLastError(), 1410, "RegisterClassExA failed");
                }
                // No WS_VISIBLE: the window never shows up.
                let hwnd = CreateWindowExA(
                    0,
                    CLASS.as_ptr(),
                    CLASS.as_ptr(),
                    0,
                    0,
                    0,
                    64,
                    64,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    instance,
                    std::ptr::null_mut(),
                );
                assert!(!hwnd.is_null(), "CreateWindowExA failed");
                let hdc = GetDC(hwnd);
                assert!(!hdc.is_null(), "GetDC failed");
                // PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, RGBA.
                let descriptor = PixelFormatDescriptor {
                    size: u16::try_from(std::mem::size_of::<PixelFormatDescriptor>()).unwrap(),
                    version: 1,
                    flags: 0x4 | 0x20 | 0x1,
                    pixel_type: 0,
                    color_bits: 24,
                    red_bits: 0,
                    red_shift: 0,
                    green_bits: 0,
                    green_shift: 0,
                    blue_bits: 0,
                    blue_shift: 0,
                    alpha_bits: 0,
                    alpha_shift: 0,
                    accum_bits: 0,
                    accum_red: 0,
                    accum_green: 0,
                    accum_blue: 0,
                    accum_alpha: 0,
                    depth_bits: 24,
                    stencil_bits: 0,
                    aux_buffers: 0,
                    layer_type: 0,
                    reserved: 0,
                    layer_mask: 0,
                    visible_mask: 0,
                    damage_mask: 0,
                };
                let format = ChoosePixelFormat(hdc, &descriptor);
                assert_ne!(format, 0, "ChoosePixelFormat failed");
                assert_ne!(SetPixelFormat(hdc, format, &descriptor), 0, "SetPixelFormat failed");
                let hglrc = wglCreateContext(hdc);
                assert!(!hglrc.is_null(), "wglCreateContext failed");
                assert_ne!(wglMakeCurrent(hdc, hglrc), 0, "wglMakeCurrent failed");

                let opengl32 = GetModuleHandleA(c"opengl32.dll".as_ptr() as *const u8);
                let context = glow::Context::from_loader_function(|name: &str| {
                    let name = name.as_ptr() as *const u8;
                    let ptr = wglGetProcAddress(name);
                    // Drivers answer 0, 1, 2 or -1 for what they do not export; the 1.1 entry
                    // points live in opengl32.dll itself.
                    (match ptr as usize {
                        0 | 1 | 2 | usize::MAX => GetProcAddress(opengl32, name),
                        _ => ptr,
                    }) as *const c_void
                });
                Self {
                    context,
                    hwnd,
                    hdc,
                    hglrc,
                }
            }
        }
    }

    impl Drop for LegacyGl {
        fn drop(&mut self) {
            // SAFETY: reversing the construction order on the handles this struct owns.
            unsafe {
                wglMakeCurrent(std::ptr::null_mut(), std::ptr::null_mut());
                wglDeleteContext(self.hglrc);
                ReleaseDC(self.hwnd, self.hdc);
                DestroyWindow(self.hwnd);
            }
        }
    }

    #[test]
    #[ignore = "opens a hidden window and an OpenGL context; run with --ignored"]
    fn uploaded_video_frames_reach_the_driver_unchanged() {
        let gl = LegacyGl::new();
        let gl = &gl.context;
        // 257 pixels wide: a row is 1028 bytes, a multiple of four only because of RGBA.
        let (width, height) = (257u16, 131u16);
        let frame: Vec<u8> = (0..usize::from(width) * usize::from(height) * 4)
            .map(|i| (i * 7 + i / 5) as u8)
            .collect();

        let texture =
            create_video_texture(gl, width, height).expect("the driver created the texture");
        upload_video_texture(gl, texture, width, height, &frame);

        // SAFETY: the context is current and `texture` was created by the code under test.
        unsafe {
            assert_eq!(gl.get_error(), glow::NO_ERROR);
            // The upload restores the binding it found (none here), so bind before querying.
            assert_eq!(gl.get_parameter_i32(glow::TEXTURE_BINDING_2D), 0);
            gl.bind_texture(glow::TEXTURE_2D, Some(texture));
            assert_eq!(
                gl.get_tex_level_parameter_i32(glow::TEXTURE_2D, 0, glow::TEXTURE_WIDTH),
                i32::from(width)
            );
            assert_eq!(
                gl.get_tex_level_parameter_i32(glow::TEXTURE_2D, 0, glow::TEXTURE_HEIGHT),
                i32::from(height)
            );
            assert_eq!(
                gl.get_tex_level_parameter_i32(
                    glow::TEXTURE_2D,
                    0,
                    glow::TEXTURE_INTERNAL_FORMAT
                ),
                glow::RGBA8 as i32,
                "the texture must be laid out like egui_glow's own color textures"
            );
            let mut read = vec![0u8; frame.len()];
            gl.get_tex_image(
                glow::TEXTURE_2D,
                0,
                glow::RGBA,
                glow::UNSIGNED_BYTE,
                glow::PixelPackData::Slice(Some(&mut read)),
            );
            assert_eq!(
                read, frame,
                "the driver stored different texels than were uploaded"
            );

            // An upload must leave whatever egui had bound the way it found it.
            let bystander = create_video_texture(gl, 4, 4).unwrap();
            gl.bind_texture(glow::TEXTURE_2D, Some(bystander));
            upload_video_texture(gl, texture, width, height, &frame);
            assert_eq!(
                gl.get_parameter_i32(glow::TEXTURE_BINDING_2D),
                bystander.0.get() as i32
            );
            gl.bind_texture(glow::TEXTURE_2D, None);
            gl.delete_texture(texture);
            gl.delete_texture(bystander);
            assert_eq!(gl.get_error(), glow::NO_ERROR);
        }
    }

    #[test]
    #[ignore = "opens a hidden window and an OpenGL context; run with --ignored"]
    fn pbo_ping_pong_partial_uploads_match_gpu_readback() {
        let gl = LegacyGl::new();
        let gl = &gl.context;
        let pool = VideoTexturePool::default();
        let frame_pool = Arc::new(proto_fdp::FdpFramePool::default());
        let mut uploader = VideoUploader::default();
        let mut gfx = GraphicalFramebuffer::new(16, 16);

        let (w, h) = (160u16, 96u16);
        let stride = usize::from(w) * 4;
        let mut cur = vec![20u8; stride * usize::from(h)];
        for px in cur.chunks_exact_mut(4) {
            px[3] = 255;
        }

        let paint_rect = |buf: &mut [u8], x0: usize, y0: usize, rw: usize, rh: usize, rgb: [u8; 3]| {
            for y in y0..y0 + rh {
                for x in x0..x0 + rw {
                    let o = y * stride + x * 4;
                    buf[o] = rgb[0];
                    buf[o + 1] = rgb[1];
                    buf[o + 2] = rgb[2];
                    buf[o + 3] = 255;
                }
            }
        };

        let readback = |gfx: &GraphicalFramebuffer| -> Vec<u8> {
            let tex = gfx.active_video().expect("active video texture").native;
            unsafe {
                gl.bind_texture(glow::TEXTURE_2D, Some(tex));
                let mut out = vec![0u8; stride * usize::from(h)];
                gl.get_tex_image(
                    glow::TEXTURE_2D,
                    0,
                    glow::RGBA,
                    glow::UNSIGNED_BYTE,
                    glow::PixelPackData::Slice(Some(&mut out)),
                );
                gl.bind_texture(glow::TEXTURE_2D, None);
                out
            }
        };

        // Frame 1 (full): allocates slot 0
        paint_rect(&mut cur, 0, 0, 160, 96, [12, 34, 56]);
        gfx.set_video_frame(w, h, frame_pool.frame(cur.clone()), None);
        assert!(gfx.upload_video(gl, &pool, &mut uploader, &mut |tw, th| {
            let native = create_video_texture(gl, tw, th)?;
            Some((egui::TextureId::User(u64::from(native.0.get())), native))
        }));
        let id0 = gfx.active_video().unwrap().id();
        assert_eq!(readback(&gfx), cur, "frame 1 GPU readback mismatch");

        // Frame 2 (partial top-left): allocates slot 1 (ping-pong)
        let prev = cur.clone();
        paint_rect(&mut cur, 10, 12, 24, 18, [220, 40, 60]);
        let d2 = proto_fdp::compute_rgba_dirty_rect(&prev, &cur, w, h);
        assert!(d2.is_some());
        gfx.set_video_frame(w, h, frame_pool.frame(cur.clone()), d2);
        assert!(gfx.upload_video(gl, &pool, &mut uploader, &mut |tw, th| {
            let native = create_video_texture(gl, tw, th)?;
            Some((egui::TextureId::User(u64::from(native.0.get())), native))
        }));
        let id1 = gfx.active_video().unwrap().id();
        assert_ne!(id0, id1, "frame 2 must flip to the second ping-pong texture");
        assert_eq!(readback(&gfx), cur, "frame 2 GPU readback mismatch");

        // Frame 3 (partial bottom-right): flips back to slot 0 and applies BOTH d2 and d3!
        let prev = cur.clone();
        paint_rect(&mut cur, 110, 60, 30, 20, [30, 210, 90]);
        let d3 = proto_fdp::compute_rgba_dirty_rect(&prev, &cur, w, h);
        assert!(d3.is_some());
        gfx.set_video_frame(w, h, frame_pool.frame(cur.clone()), d3);
        assert!(gfx.upload_video(gl, &pool, &mut uploader, &mut |tw, th| {
            let native = create_video_texture(gl, tw, th)?;
            Some((egui::TextureId::User(u64::from(native.0.get())), native))
        }));
        assert_eq!(gfx.active_video().unwrap().id(), id0, "frame 3 must flip back to slot 0");
        assert_eq!(
            readback(&gfx),
            cur,
            "slot 0 must reflect BOTH frame 2 and frame 3 partial dirty rects"
        );

        // Frame 4 (full-width band): flips to slot 1
        let prev = cur.clone();
        paint_rect(&mut cur, 0, 40, 160, 8, [90, 120, 240]);
        let d4 = proto_fdp::compute_rgba_dirty_rect(&prev, &cur, w, h);
        gfx.set_video_frame(w, h, frame_pool.frame(cur.clone()), d4);
        assert!(gfx.upload_video(gl, &pool, &mut uploader, &mut |tw, th| {
            let native = create_video_texture(gl, tw, th)?;
            Some((egui::TextureId::User(u64::from(native.0.get())), native))
        }));
        assert_eq!(gfx.active_video().unwrap().id(), id1);
        assert_eq!(readback(&gfx), cur, "frame 4 full-width band mismatch");

        // Verify GL state cleanliness (zero errors, PBO unbound, texture unbound)
        unsafe {
            assert_eq!(gl.get_parameter_i32(glow::TEXTURE_BINDING_2D), 0);
            if uploader.pbos.is_some() {
                assert_eq!(gl.get_parameter_i32(glow::PIXEL_UNPACK_BUFFER_BINDING), 0);
            }
            uploader.destroy(gl);
            for slot in gfx.video_slots.iter().flatten() {
                gl.delete_texture(slot.texture.native);
            }
            assert_eq!(gl.get_error(), glow::NO_ERROR);
        }
    }

    /// Everything between a live `ferrumd --video h264` and the screen except egui's paint call:
    /// real H.264 stream over TCP -> reader task decoding into pooled buffers ->
    /// `GraphicalFramebuffer::upload_video` -> GL texture -> readback from the GPU.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "needs a running ferrumd --video h264; FERRUMTERM_LIVE_FDP=127.0.0.1:14979 cargo test ... --ignored"]
    async fn live_video_frames_reach_the_texture_through_the_reader() {
        let Ok(addr) = std::env::var("FERRUMTERM_LIVE_FDP") else {
            return;
        };
        let (host, port) = addr.rsplit_once(':').expect("FERRUMTERM_LIVE_FDP must be host:port");
        let (event_tx, mut events) = tokio::sync::mpsc::channel::<FdpClientEvent>(64);
        let _session = FdpSessionHandle::connect(
            FdpConnectConfig {
                client_name: "ferrumterm-live-test".into(),
                transport: FdpTransport::Tcp {
                    host: host.into(),
                    port: port.parse().expect("a port number"),
                    auth_token: None,
                    proxy_type: core_types::ProxyType::None,
                    proxy_host: None,
                    proxy_port: 0,
                    proxy_username: None,
                    proxy_password: None,
                },
                preferred_fps: 30,
                preferred_quality: 90,
                initial_width: 0,
                initial_height: 0,
            },
            event_tx,
            Box::new(|_err| {}),
        )
        .await
        .expect("connect to the live server");

        let gl = LegacyGl::new();
        let gl = &gl.context;
        let pool = VideoTexturePool::default();
        let mut uploader = VideoUploader::default();
        let mut gfx = GraphicalFramebuffer::new(16, 16);
        let mut uploaded = 0usize;
        let mut last: Option<(u16, u16, Vec<u8>)> = None;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while uploaded < 30 && std::time::Instant::now() < deadline {
            let next = tokio::time::timeout(std::time::Duration::from_millis(3000), events.recv())
                .await
                .expect("the stream stalled");
            let FdpClientEvent::VideoFrame {
                width,
                height,
                frame,
                dirty_rect,
                ..
            } = next.expect("the stream ended")
            else {
                continue;
            };
            gfx.set_video_frame(width, height, frame, dirty_rect);
            last = Some((
                width,
                height,
                gfx.pending_video
                    .as_ref()
                    .expect("just adopted")
                    .frame
                    .pixels()
                    .to_vec(),
            ));
            assert!(gfx.upload_video(gl, &pool, &mut uploader, &mut |w, h| {
                let native = create_video_texture(gl, w, h)?;
                Some((egui::TextureId::User(u64::from(native.0.get())), native))
            }));
            assert!(gfx.show_video && gfx.pending_video.is_none());
            uploaded += 1;
        }
        assert!(uploaded >= 5, "only {uploaded} frames arrived");
        let (width, height, pixels) = last.expect("frames were uploaded");

        // SAFETY: the context is current and the texture is the one `upload_video` filled.
        let read = unsafe {
            let texture = gfx.active_video().expect("uploaded").native;
            gl.bind_texture(glow::TEXTURE_2D, Some(texture));
            let mut read = vec![0u8; pixels.len()];
            gl.get_tex_image(
                glow::TEXTURE_2D,
                0,
                glow::RGBA,
                glow::UNSIGNED_BYTE,
                glow::PixelPackData::Slice(Some(&mut read)),
            );
            gl.bind_texture(glow::TEXTURE_2D, None);
            read
        };
        uploader.destroy(gl);
        assert_eq!(read, pixels, "the GPU holds a different picture than was decoded");
        if let Ok(dump) = std::env::var("FERRUMTERM_LIVE_DUMP") {
            std::fs::write(&dump, &read).expect("write the decoded frame");
            println!("wrote {width}x{height} RGBA frame to {dump}");
        }

        // The desktop behind the test server is a dark terminal, a red window and black around.
        let at = |x: usize, y: usize| {
            let o = (y * usize::from(width) + x) * 4;
            [read[o], read[o + 1], read[o + 2]]
        };
        assert_eq!((width, height), (1280, 720));
        assert!(at(1100, 200).iter().all(|c| *c < 24), "empty desktop must be black");
        let reds = (0..usize::from(height) * usize::from(width))
            .filter(|&i| read[i * 4] > 100 && read[i * 4 + 1] < 60 && read[i * 4 + 2] < 60)
            .count();
        // The mover window is about 265×115 pixels and drifts across the lower right.
        assert!(reds > 15_000, "the red window is missing from the picture ({reds} px)");
        let text_whites = (0..usize::from(height) * usize::from(width) / 4)
            .filter(|&i| read[i * 16] > 180 && read[i * 16 + 1] > 180)
            .count();
        assert!(text_whites > 500, "the terminal text is missing ({text_whites} px)");

    }
}
