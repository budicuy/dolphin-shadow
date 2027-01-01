// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `cfgmgr32.dll` (11 stub manajemen node perangkat).

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::define_traced_stub;
use crate::runtime::traced_stub::StubReturnKind;

pub use crate::win32::handles::BUILTIN_CFGMGR32_HANDLE;

const CR_NO_SUCH_DEVNODE: u32 = 13;

// --- `cfgmgr32.dll` (11 traced stubs) ---

define_traced_stub!(cm_get_child, "cfgmgr32.dll", "CM_Get_Child", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_devnode_property_w, "cfgmgr32.dll", "CM_Get_DevNode_PropertyW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_devnode_prop_w, "cfgmgr32.dll", "CM_Get_DevNode_Registry_PropertyW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_devnode_status, "cfgmgr32.dll", "CM_Get_DevNode_Status", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_device_id_w, "cfgmgr32.dll", "CM_Get_Device_IDW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_device_id_list_w, "cfgmgr32.dll", "CM_Get_Device_ID_ListW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_device_id_list_size_w, "cfgmgr32.dll", "CM_Get_Device_ID_List_SizeW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_parent, "cfgmgr32.dll", "CM_Get_Parent", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_sibling, "cfgmgr32.dll", "CM_Get_Sibling", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_locate_devnode_w, "cfgmgr32.dll", "CM_Locate_DevNodeW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_open_devnode_key, "cfgmgr32.dll", "CM_Open_DevNode_Key", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));

extern "win64" fn cm_map_cr_to_win32_err(cr: u32, default_err: u32) -> u32 {
    if cr == 0 { 0 } else { default_err }
}

/// resolve_cfgmgr32_symbol - Resolver modul builtin `cfgmgr32.dll`.
pub fn resolve_cfgmgr32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CM_MapCrToWin32Err" => (cm_map_cr_to_win32_err as *const ()).addr(),
        "CM_Get_Child" => (cm_get_child as *const ()).addr(),
        "CM_Get_DevNode_PropertyW" => (cm_get_devnode_property_w as *const ()).addr(),
        "CM_Get_DevNode_Registry_PropertyW" => (cm_get_devnode_prop_w as *const ()).addr(),
        "CM_Get_DevNode_Status" => (cm_get_devnode_status as *const ()).addr(),
        "CM_Get_Device_IDW" => (cm_get_device_id_w as *const ()).addr(),
        "CM_Get_Device_ID_ListW" => (cm_get_device_id_list_w as *const ()).addr(),
        "CM_Get_Device_ID_List_SizeW" => (cm_get_device_id_list_size_w as *const ()).addr(),
        "CM_Get_Parent" => (cm_get_parent as *const ()).addr(),
        "CM_Get_Sibling" => (cm_get_sibling as *const ()).addr(),
        "CM_Locate_DevNodeW" => (cm_locate_devnode_w as *const ()).addr(),
        "CM_Open_DevNode_Key" => (cm_open_devnode_key as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

