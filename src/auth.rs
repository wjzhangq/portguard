//! Caller authorization (PRD 5.1, 5.2): the peer uid from SO_PEERCRED is
//! mapped to its user and groups through NSS on every request, so group
//! changes apply immediately.

use std::ffi::{CStr, CString};

use crate::proto::Level;

pub struct User {
    pub name: String,
    pub gid: u32,
}

/// Look up a user by uid. `None` if the uid has no passwd entry.
pub fn user(uid: u32) -> Option<User> {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call; buf outlives the use of pw fields.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(pw.pw_name) }
        .to_string_lossy()
        .into_owned();
    Some(User {
        name,
        gid: pw.pw_gid,
    })
}

/// Primary and supplementary group ids of a user.
pub fn groups(u: &User) -> Vec<u32> {
    let Ok(name) = CString::new(u.name.as_str()) else {
        return vec![u.gid];
    };
    let mut n: libc::c_int = 64;
    loop {
        let mut v = vec![0 as libc::gid_t; n as usize];
        // SAFETY: v has room for n entries; getgrouplist updates n.
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), u.gid, v.as_mut_ptr(), &mut n) };
        if rc >= 0 {
            v.truncate(n as usize);
            return v;
        }
        if n as usize <= v.len() {
            n = v.len() as libc::c_int * 2;
        }
        if n > 65536 {
            return vec![u.gid];
        }
    }
}

/// gid of a group name. `None` for an empty name or unknown group.
pub fn group_gid(name: &str) -> Option<u32> {
    if name.is_empty() {
        return None;
    }
    let cname = CString::new(name).ok()?;
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 64 * 1024];
    let mut out: *mut libc::group = std::ptr::null_mut();
    // SAFETY: as in `user`.
    let rc = unsafe {
        libc::getgrnam_r(
            cname.as_ptr(),
            &mut gr,
            buf.as_mut_ptr(),
            buf.len(),
            &mut out,
        )
    };
    (rc == 0 && !out.is_null()).then_some(gr.gr_gid)
}

/// Permission level of `uid` given the configured group names.
pub fn level(uid: u32, read_group: &str, admin_group: &str) -> (String, Level) {
    if uid == 0 {
        return ("root".into(), Level::Admin);
    }
    let Some(u) = user(uid) else {
        return (format!("uid {uid}"), Level::None);
    };
    let gids = groups(&u);
    let member = |g: &str| group_gid(g).is_some_and(|gid| gids.contains(&gid));
    let lvl = if member(admin_group) {
        Level::Admin
    } else if member(read_group) {
        Level::Read
    } else {
        Level::None
    };
    (u.name, lvl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_admin() {
        assert_eq!(level(0, "", "").1, Level::Admin);
        assert!(user(0).is_some_and(|u| u.name == "root"));
        assert_eq!(group_gid(""), None);
    }
}
