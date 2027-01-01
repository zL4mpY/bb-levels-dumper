use std::{
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use windows::{
    Win32::{
        Foundation::{ERROR_CANCELLED, HWND},
        System::Com::*,
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{HSTRING, PCWSTR},
};
use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

pub fn handle(window: &winit::window::Window) -> HWND {
    match window.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(w)) => HWND(w.hwnd.get() as _),
        _ => HWND::default(),
    }
}

pub fn choose(initial: &Path, private: bool) -> windows::core::Result<Option<PathBuf>> {
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        struct Com;
        impl Drop for Com {
            fn drop(&mut self) {
                unsafe { CoUninitialize() }
            }
        }
        let _com = Com;
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
        dialog.SetOptions(
            dialog.GetOptions()? | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST,
        )?;
        if let Ok(folder) =
            SHCreateItemFromParsingName::<_, _, IShellItem>(&HSTRING::from(initial), None)
        {
            dialog.SetFolder(&folder)?;
        }
        let title = if private {
            tr!(
                "Select private levels folder",
                "Выберите папку приватных уровней"
            )
        } else {
            tr!("Select saves folder", "Выберите папку сохранений")
        };
        dialog.SetTitle(&HSTRING::from(title))?;
        if let Err(e) = dialog.Show(None) {
            if e.code() == ERROR_CANCELLED.to_hresult() {
                return Ok(None);
            }
            return Err(e);
        }
        let value = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let path = value.to_string();
        CoTaskMemFree(Some(value.0.cast()));
        Ok(Some(PathBuf::from(path?)))
    }
}

pub fn recycle(owner: HWND, files: &[PathBuf]) -> Result<(), String> {
    if files.is_empty() || files.iter().any(|p| !p.is_absolute() || !p.is_file()) {
        return Err(tr!("File not found", "Файл не найден").into());
    }
    let mut list = Vec::new();
    for file in files {
        list.extend(file.as_os_str().encode_wide());
        list.push(0);
    }
    list.push(0);
    let mut op = SHFILEOPSTRUCTW {
        hwnd: owner,
        wFunc: FO_DELETE,
        pFrom: PCWSTR(list.as_ptr()),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_WANTNUKEWARNING).0 as u16,
        ..Default::default()
    };
    let code = unsafe { SHFileOperationW(&mut op) };
    if code != 0 || op.fAnyOperationsAborted.as_bool() {
        return Err(tr_fmt!(
            "Deletion failed or cancelled ({code})",
            "Удаление отменено или не удалось ({code})"
        ));
    }
    Ok(())
}

#[derive(Default)]
pub struct Desktop {
    pub owner: HWND,
    icon: bool,
}

fn wide(text: &str, buf: &mut [u16]) {
    let mut n = 0;
    for c in text.chars() {
        if n + c.len_utf16() >= buf.len() {
            break;
        }
        n += c.encode_utf16(&mut buf[n..]).len();
    }
}

impl Desktop {
    pub fn notify(&mut self, title: &str, message: &str) -> bool {
        unsafe {
            let mut data = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: self.owner,
                uID: 1,
                uFlags: NIF_ICON | NIF_TIP | NIF_INFO,
                hIcon: LoadIconW(None, IDI_APPLICATION).unwrap_or_default(),
                dwInfoFlags: NIIF_INFO,
                ..Default::default()
            };
            wide("Beat Bounce Level Dumper", &mut data.szTip);
            wide(title, &mut data.szInfoTitle);
            wide(message, &mut data.szInfo);
            self.icon = (self.icon && Shell_NotifyIconW(NIM_MODIFY, &data).as_bool())
                || Shell_NotifyIconW(NIM_ADD, &data).as_bool();
            self.icon
        }
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        if self.icon {
            let data = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: self.owner,
                uID: 1,
                ..Default::default()
            };
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &data);
            }
        }
    }
}
