use super::{CaptureError, CaptureStatus, ScreenCapturer};
use std::mem::size_of;
use tracing::{info, warn};
use windows::core::{Interface, BOOL};
use windows::Win32::Foundation::{HMODULE, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
    D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::{
    IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST,
    DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, EnumDisplayMonitors,
    GetDC, GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, HBITMAP, HDC, HMONITOR, SRCCOPY,
};

#[derive(Debug, Clone)]
struct MonitorRect {
    left: i32,
    top: i32,
    width: u16,
    height: u16,
}

unsafe extern "system" fn enum_monitor_cb(
    _hmon: HMONITOR,
    _hdc: HDC,
    rect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let list = &mut *(lparam.0 as *mut Vec<MonitorRect>);
    let r = *rect;
    let w = (r.right - r.left).max(1) as u16;
    let h = (r.bottom - r.top).max(1) as u16;
    list.push(MonitorRect {
        left: r.left,
        top: r.top,
        width: w,
        height: h,
    });
    BOOL(1)
}

fn enumerate_monitors() -> Vec<MonitorRect> {
    let mut list = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(enum_monitor_cb),
            LPARAM(&mut list as *mut Vec<MonitorRect> as isize),
        );
    }
    if list.is_empty() {
        list.push(MonitorRect {
            left: 0,
            top: 0,
            width: 1280,
            height: 720,
        });
    }
    list
}

struct DxgiDuplicator {
    _device: ID3D11Device,
    context: ID3D11DeviceContext,
    dupl: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    width: u16,
    height: u16,
}

impl DxgiDuplicator {
    fn try_init(monitor_idx: u16) -> Result<Self, CaptureError> {
        unsafe {
            let mut device = None;
            let mut context = None;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| CaptureError::Backend(format!("D3D11CreateDevice: {e}")))?;

            let device = device.ok_or_else(|| CaptureError::Backend("no d3d11 device".into()))?;
            let context = context.ok_or_else(|| CaptureError::Backend("no d3d11 context".into()))?;

            let dxgi_dev: IDXGIDevice = device
                .cast()
                .map_err(|e| CaptureError::Backend(format!("IDXGIDevice cast: {e}")))?;
            let adapter = dxgi_dev
                .GetAdapter()
                .map_err(|e| CaptureError::Backend(format!("GetAdapter: {e}")))?;
            let output = adapter
                .EnumOutputs(monitor_idx as u32)
                .map_err(|e| CaptureError::Backend(format!("EnumOutputs: {e}")))?;
            let output1: IDXGIOutput1 = output
                .cast()
                .map_err(|e| CaptureError::Backend(format!("IDXGIOutput1 cast: {e}")))?;
            let desc = output1
                .GetDesc()
                .map_err(|e| CaptureError::Backend(format!("GetDesc: {e}")))?;
            let width = (desc.DesktopCoordinates.right - desc.DesktopCoordinates.left).max(1) as u16;
            let height = (desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top).max(1) as u16;

            let dupl = output1
                .DuplicateOutput(&device)
                .map_err(|e| CaptureError::Backend(format!("DuplicateOutput: {e}")))?;

            let tex_desc = D3D11_TEXTURE2D_DESC {
                Width: width as u32,
                Height: height as u32,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging = None;
            device
                .CreateTexture2D(&tex_desc, None, Some(&mut staging))
                .map_err(|e| CaptureError::Backend(format!("CreateTexture2D: {e}")))?;
            let staging = staging.ok_or_else(|| CaptureError::Backend("no staging tex".into()))?;

            Ok(Self {
                _device: device,
                context,
                dupl,
                staging,
                width,
                height,
            })
        }
    }

    fn capture(&mut self, out_rgba: &mut Vec<u8>) -> Result<CaptureStatus, CaptureError> {
        unsafe {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut res: Option<IDXGIResource> = None;
            match self.dupl.AcquireNextFrame(16, &mut info, &mut res) {
                Ok(()) => {}
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    return Ok(CaptureStatus {
                        width: self.width,
                        height: self.height,
                        changed: false,
                    });
                }
                Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                    return Err(CaptureError::Backend("DXGI access lost".into()));
                }
                Err(e) => {
                    return Err(CaptureError::Backend(format!("AcquireNextFrame: {e}")));
                }
            }

            let res = res.ok_or_else(|| CaptureError::Backend("missing frame resource".into()))?;
            let frame_tex: ID3D11Texture2D = res
                .cast()
                .map_err(|e| CaptureError::Backend(format!("texture cast: {e}")))?;

            self.context.CopyResource(&self.staging, &frame_tex);
            let _ = self.dupl.ReleaseFrame();

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| CaptureError::Backend(format!("Map staging: {e}")))?;

            let w = self.width as usize;
            let h = self.height as usize;
            out_rgba.resize(w * h * 4, 0);
            let src_pitch = mapped.RowPitch as usize;
            let src_ptr = mapped.pData as *const u8;

            for y in 0..h {
                let row_src = std::slice::from_raw_parts(src_ptr.add(y * src_pitch), w * 4);
                let row_dst = &mut out_rgba[y * w * 4..(y + 1) * w * 4];
                // Convert BGRA -> RGBA in place during copy
                for (s, d) in row_src.chunks_exact(4).zip(row_dst.chunks_exact_mut(4)) {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }

            self.context.Unmap(&self.staging, 0);
            Ok(CaptureStatus {
                width: self.width,
                height: self.height,
                changed: true,
            })
        }
    }
}

/// Windows 10/11 DXGI Desktop Duplication capturer with automatic Win32 GDI BitBlt fallback.
pub struct WindowsCapturer {
    monitors: Vec<MonitorRect>,
    active: u16,
    dxgi: Option<DxgiDuplicator>,
    gdi_scratch: Vec<u8>,
}

impl WindowsCapturer {
    pub fn new() -> Result<Self, CaptureError> {
        let monitors = enumerate_monitors();
        let dxgi = match DxgiDuplicator::try_init(0) {
            Ok(d) => {
                info!("Initialized Windows DXGI Desktop Duplication ({}x{})", d.width, d.height);
                Some(d)
            }
            Err(e) => {
                warn!("DXGI unavailable ({e}); falling back to CPU Win32 GDI BitBlt");
                None
            }
        };
        Ok(Self {
            monitors,
            active: 0,
            dxgi,
            gdi_scratch: Vec::new(),
        })
    }

    fn capture_gdi(&mut self, out_rgba: &mut Vec<u8>) -> Result<CaptureStatus, CaptureError> {
        let mon = &self.monitors[self.active as usize];
        let w = mon.width as i32;
        let h = mon.height as i32;
        unsafe {
            let screen_dc = GetDC(None);
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            let bmp: HBITMAP = CreateCompatibleBitmap(screen_dc, w, h);
            let old = SelectObject(mem_dc, bmp.into());

            let blt_ok = BitBlt(mem_dc, 0, 0, w, h, Some(screen_dc), mon.left, mon.top, SRCCOPY);
            if blt_ok.is_err() {
                SelectObject(mem_dc, old);
                let _ = DeleteObject(bmp.into());
                let _ = DeleteDC(mem_dc);
                ReleaseDC(None, screen_dc);
                return Err(CaptureError::Backend("GDI BitBlt failed".into()));
            }

            let mut bmi = BITMAPINFO::default();
            bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h; // top-down
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB.0;

            let byte_len = (w as usize) * (h as usize) * 4;
            self.gdi_scratch.resize(byte_len, 0);
            GetDIBits(
                mem_dc,
                bmp,
                0,
                h as u32,
                Some(self.gdi_scratch.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            );

            SelectObject(mem_dc, old);
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem_dc);
            ReleaseDC(None, screen_dc);

            out_rgba.resize(byte_len, 0);
            for (s, d) in self
                .gdi_scratch
                .chunks_exact(4)
                .zip(out_rgba.chunks_exact_mut(4))
            {
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = 255;
            }
            Ok(CaptureStatus {
                width: mon.width,
                height: mon.height,
                changed: true,
            })
        }
    }
}

impl ScreenCapturer for WindowsCapturer {
    fn monitor_count(&self) -> u16 {
        self.monitors.len() as u16
    }

    fn active_monitor(&self) -> u16 {
        self.active
    }

    fn select_monitor(&mut self, index: u16) -> Result<(), CaptureError> {
        if (index as usize) >= self.monitors.len() {
            return Err(CaptureError::InvalidMonitor(index));
        }
        self.active = index;
        self.dxgi = DxgiDuplicator::try_init(index).ok();
        Ok(())
    }

    fn dimensions(&self) -> (u16, u16) {
        if let Some(ref d) = self.dxgi {
            (d.width, d.height)
        } else {
            let m = &self.monitors[self.active as usize];
            (m.width, m.height)
        }
    }

    fn capture_rgba(&mut self, out_rgba: &mut Vec<u8>) -> Result<CaptureStatus, CaptureError> {
        if let Some(ref mut dxgi) = self.dxgi {
            match dxgi.capture(out_rgba) {
                Ok(st) => return Ok(st),
                Err(e) => {
                    warn!("DXGI capture fault ({e}), switching to GDI fallback");
                    self.dxgi = None;
                }
            }
        }
        self.capture_gdi(out_rgba)
    }
}
