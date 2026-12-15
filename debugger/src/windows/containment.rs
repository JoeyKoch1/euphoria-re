use std::ffi::c_void;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx,
    FreeSid, PSID, SECURITY_NT_AUTHORITY, SID_AND_ATTRIBUTES, SecurityImpersonation,
    SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TokenIntegrityLevel, TokenPrimary,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_UILIMIT_EXITWINDOWS, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::shield::ShieldConfig;

const BUILTIN_DOMAIN_RID: u32 = 32;
const ALIAS_ADMINS_RID: u32 = 544;
const MANDATORY_LOW_RID: u32 = 4096;
const GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
const GROUP_INTEGRITY: u32 = 0x60;
const PROCESS_BREAK_ON_TERMINATION: u32 = 29;
const BYTES_PER_MB: usize = 1024 * 1024;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtSetInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *const c_void,
        process_information_length: u32,
    ) -> i32;
}

fn last_error_message(what: &str) -> String {
    let code = unsafe { GetLastError() };
    format!(
        "{what} failed: {}",
        std::io::Error::from_raw_os_error(code as i32)
    )
}

fn sid(sub_authorities: &[u32]) -> Result<PSID, String> {
    let ident = SECURITY_NT_AUTHORITY;
    let mut slots = [0u32; 8];
    slots[..sub_authorities.len()].copy_from_slice(sub_authorities);
    let mut result: PSID = std::ptr::null_mut();
    let ok = unsafe {
        AllocateAndInitializeSid(
            &ident,
            sub_authorities.len() as u8,
            slots[0],
            slots[1],
            slots[2],
            slots[3],
            slots[4],
            slots[5],
            slots[6],
            slots[7],
            &mut result,
        )
    };
    if ok == 0 || result.is_null() {
        return Err(last_error_message("Creating a SID"));
    }
    Ok(result)
}

pub fn restricted_token() -> Result<(HANDLE, Option<String>), String> {
    let mut source: HANDLE = std::ptr::null_mut();
    let opened = unsafe {
        windows_sys::Win32::System::Threading::OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | 0x80,
            &mut source,
        )
    };
    if opened == 0 || source.is_null() {
        return Err(last_error_message("Opening your token"));
    }

    let token = create_token(source);
    unsafe { CloseHandle(source) };
    let token = token?;

    let (token, warning) = with_integrity(token)?;
    let (token, duplicate_warning) = finish_token(token);
    Ok((token, warning.or(duplicate_warning)))
}

fn finish_token(token: HANDLE) -> (HANDLE, Option<String>) {
    let mut primary: HANDLE = std::ptr::null_mut();
    let duplicated = unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
    };
    if duplicated == 0 || primary.is_null() {
        let warning = last_error_message("Duplicating the restricted token");
        return (token, Some(warning));
    }
    unsafe { CloseHandle(token) };
    (primary, None)
}

fn with_integrity(token: HANDLE) -> Result<(HANDLE, Option<String>), String> {
    let low_sid = sid(&[MANDATORY_LOW_RID]);
    match low_sid {
        Ok(low_sid) => {
            let label = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: low_sid,
                    Attributes: GROUP_INTEGRITY,
                },
            };
            let applied = unsafe {
                SetTokenInformation(
                    token,
                    TokenIntegrityLevel,
                    &label as *const TOKEN_MANDATORY_LABEL as *const c_void,
                    std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32,
                )
            };
            unsafe { FreeSid(low_sid) };
            if applied == 0 {
                let warning = last_error_message("Setting the low integrity level");
                return Ok((token, Some(warning)));
            }
            Ok((token, None))
        }
        Err(error) => Ok((token, Some(error))),
    }
}

fn create_token(source: HANDLE) -> Result<HANDLE, String> {
    let admin_sid = sid(&[BUILTIN_DOMAIN_RID, ALIAS_ADMINS_RID])?;
    let deny = [SID_AND_ATTRIBUTES {
        Sid: admin_sid,
        Attributes: GROUP_USE_FOR_DENY_ONLY,
    }];
    let mut created: HANDLE = std::ptr::null_mut();
    let ok = unsafe {
        CreateRestrictedToken(
            source,
            DISABLE_MAX_PRIVILEGE,
            deny.len() as u32,
            deny.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut created,
        )
    };
    unsafe { FreeSid(admin_sid) };
    if ok == 0 || created.is_null() {
        return Err(last_error_message("Restricting your token"));
    }
    Ok(created)
}

pub fn create_job(config: &ShieldConfig) -> Result<Option<HANDLE>, String> {
    if !config.job_limits {
        return Ok(None);
    }
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(last_error_message("Creating the containment job"));
    }

    let mut flags: JOB_OBJECT_LIMIT = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    if config.memory_limit_mb > 0 {
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        info.ProcessMemoryLimit = (config.memory_limit_mb as usize).saturating_mul(BYTES_PER_MB);
    }
    if config.active_process_limit > 0 {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = config.active_process_limit;
    }
    info.BasicLimitInformation.LimitFlags = flags;
    let configured = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if configured == 0 {
        let error = last_error_message("Setting job limits");
        unsafe { CloseHandle(job) };
        return Err(error);
    }

    if config.block_exit_windows {
        let ui_info = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_EXITWINDOWS,
        };
        let ui_set = unsafe {
            SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                &ui_info as *const JOBOBJECT_BASIC_UI_RESTRICTIONS as *const c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        };
        if ui_set == 0 {
            let error = last_error_message("Setting job UI limits");
            unsafe { CloseHandle(job) };
            return Err(error);
        }
    }
    Ok(Some(job))
}

pub fn clear_break_on_termination(process: HANDLE) -> Result<bool, String> {
    if process.is_null() {
        return Ok(false);
    }
    let mut value: u32 = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_BREAK_ON_TERMINATION,
            &mut value as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(format!("Querying break-on-termination failed: {status:#x}"));
    }
    if value == 0 {
        return Ok(false);
    }
    let zero: u32 = 0;
    let status = unsafe {
        NtSetInformationProcess(
            process,
            PROCESS_BREAK_ON_TERMINATION,
            &zero as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if status < 0 {
        return Err(format!(
            "Clearing break-on-termination failed: {status:#x}"
        ));
    }
    Ok(true)
}

#[cfg(target_arch = "x86_64")]
pub fn hypervisor_present() -> bool {
    let info = std::arch::x86_64::__cpuid(1);
    info.ecx & (1 << 31) != 0
}

#[cfg(not(target_arch = "x86_64"))]
pub fn hypervisor_present() -> bool {
    false
}
