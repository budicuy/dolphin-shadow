// Copyright (c) budicuy by dolphin developer 2026
//! Fallback traced stubs `msvcp140.dll` (118) dan `concrt140.dll` (6) (`FallbackAfterDisk`).

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::define_traced_stub;
use crate::runtime::traced_stub::StubReturnKind;

// --- 118 fallback traced stubs `msvcp140.dll` (`FallbackAfterDisk`) ---
define_traced_stub!(msvcp140_stub_000, "msvcp140.dll", "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_001, "msvcp140.dll", "??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_002, "msvcp140.dll", "??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_003, "msvcp140.dll", "??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_004, "msvcp140.dll", "??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_005, "msvcp140.dll", "??0?$codecvt@_WDU_Mbstatet@@@std@@QEAA@_K@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_006, "msvcp140.dll", "??0_Lockit@std@@QEAA@H@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_007, "msvcp140.dll", "??0task_continuation_context@Concurrency@@AEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_008, "msvcp140.dll", "??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_009, "msvcp140.dll", "??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_010, "msvcp140.dll", "??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_011, "msvcp140.dll", "??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_012, "msvcp140.dll", "??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_013, "msvcp140.dll", "??1_Lockit@std@@QEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_014, "msvcp140.dll", "??4?$_Yarn@D@std@@QEAAAEAV01@PEBD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_015, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_016, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_017, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_018, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_019, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_020, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_021, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_022, "msvcp140.dll", "??Bid@locale@std@@QEAA_KXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_023, "msvcp140.dll", "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_024, "msvcp140.dll", "??_7?$codecvt@_WDU_Mbstatet@@@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_025, "msvcp140.dll", "??_7_Facet_base@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_026, "msvcp140.dll", "??_7codecvt_base@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_027, "msvcp140.dll", "??_7facet@locale@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_028, "msvcp140.dll", "??_7ios_base@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_029, "msvcp140.dll", "?GetCurrentThreadId@platform@details@Concurrency@@YAJXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_030, "msvcp140.dll", "?ReportUnhandledError@_ExceptionHolder@details@Concurrency@@AEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_031, "msvcp140.dll", "?_CallInContext@_ContextCallback@details@Concurrency@@QEBAXV?$function@$$A6AXXZ@std@@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_032, "msvcp140.dll", "?_Capture@_ContextCallback@details@Concurrency@@AEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_033, "msvcp140.dll", "?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_034, "msvcp140.dll", "?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_035, "msvcp140.dll", "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_036, "msvcp140.dll", "?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_037, "msvcp140.dll", "?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_038, "msvcp140.dll", "?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_039, "msvcp140.dll", "?_Gninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_040, "msvcp140.dll", "?_Incref@facet@locale@std@@UEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_041, "msvcp140.dll", "?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_042, "msvcp140.dll", "?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_043, "msvcp140.dll", "?_Ios_base_dtor@ios_base@std@@CAXPEAV12@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_044, "msvcp140.dll", "?_Locimp_Addfac@_Locimp@locale@std@@CAXPEAV123@PEAVfacet@23@_K@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_045, "msvcp140.dll", "?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_046, "msvcp140.dll", "?_LogCancelTask@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_047, "msvcp140.dll", "?_LogScheduleTask@_TaskEventLogger@details@Concurrency@@QEAAX_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_048, "msvcp140.dll", "?_LogTaskCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_049, "msvcp140.dll", "?_LogTaskExecutionCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_050, "msvcp140.dll", "?_LogWorkItemCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_051, "msvcp140.dll", "?_LogWorkItemStarted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_052, "msvcp140.dll", "?_New_Locimp@_Locimp@locale@std@@CAPEAV123@AEBV123@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_053, "msvcp140.dll", "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_054, "msvcp140.dll", "?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_055, "msvcp140.dll", "?_Release_chore@details@Concurrency@@YAXPEAU_Threadpool_chore@12@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_056, "msvcp140.dll", "?_ReportUnobservedException@details@Concurrency@@YAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_057, "msvcp140.dll", "?_Reset@_ContextCallback@details@Concurrency@@AEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_058, "msvcp140.dll", "?_Rethrow_future_exception@std@@YAXVexception_ptr@1@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_059, "msvcp140.dll", "?_Schedule_chore@details@Concurrency@@YAHPEAU_Threadpool_chore@12@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_060, "msvcp140.dll", "?_Syserror_map@std@@YAPEBDH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_061, "msvcp140.dll", "?_Throw_C_error@std@@YAXH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_062, "msvcp140.dll", "?_Throw_future_error@std@@YAXAEBVerror_code@1@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_063, "msvcp140.dll", "?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_064, "msvcp140.dll", "?_XGetLastError@std@@YAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_065, "msvcp140.dll", "?_Xbad_function_call@std@@YAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_066, "msvcp140.dll", "?_Xlength_error@std@@YAXPEBD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_067, "msvcp140.dll", "?_Xout_of_range@std@@YAXPEBD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_068, "msvcp140.dll", "?__ExceptionPtrAssign@@YAXPEAXPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_069, "msvcp140.dll", "?__ExceptionPtrCopy@@YAXPEAXPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_070, "msvcp140.dll", "?__ExceptionPtrCreate@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_071, "msvcp140.dll", "?__ExceptionPtrCurrentException@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_072, "msvcp140.dll", "?__ExceptionPtrDestroy@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_073, "msvcp140.dll", "?__ExceptionPtrRethrow@@YAXPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_074, "msvcp140.dll", "?__ExceptionPtrToBool@@YA_NPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_075, "msvcp140.dll", "?always_noconv@codecvt_base@std@@QEBA_NXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_076, "msvcp140.dll", "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_077, "msvcp140.dll", "?classic@locale@std@@SAAEBV12@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_078, "msvcp140.dll", "?exceptions@ios_base@std@@QEAAXH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_079, "msvcp140.dll", "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_080, "msvcp140.dll", "?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_081, "msvcp140.dll", "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_082, "msvcp140.dll", "?id@?$codecvt@_WDU_Mbstatet@@@std@@2V0locale@2@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_083, "msvcp140.dll", "?id@?$ctype@D@std@@2V0locale@2@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_084, "msvcp140.dll", "?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_085, "msvcp140.dll", "?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_086, "msvcp140.dll", "?in@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_W3AEAPEA_W@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_087, "msvcp140.dll", "?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_088, "msvcp140.dll", "?out@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEB_W1AEAPEB_WPEAD3AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_089, "msvcp140.dll", "?pubsetbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAPEAV12@PEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_090, "msvcp140.dll", "?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_091, "msvcp140.dll", "?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_092, "msvcp140.dll", "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_093, "msvcp140.dll", "?seekp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_094, "msvcp140.dll", "?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_095, "msvcp140.dll", "?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_096, "msvcp140.dll", "?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_097, "msvcp140.dll", "?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_098, "msvcp140.dll", "?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_099, "msvcp140.dll", "?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_100, "msvcp140.dll", "?tellg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_101, "msvcp140.dll", "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_102, "msvcp140.dll", "?uncaught_exception@std@@YA_NXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_103, "msvcp140.dll", "?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_104, "msvcp140.dll", "?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_105, "msvcp140.dll", "?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_106, "msvcp140.dll", "?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_107, "msvcp140.dll", "?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_108, "msvcp140.dll", "_Cnd_broadcast", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_109, "msvcp140.dll", "_Cnd_destroy_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_110, "msvcp140.dll", "_Cnd_init_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_111, "msvcp140.dll", "_Cnd_register_at_thread_exit", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_112, "msvcp140.dll", "_Cnd_unregister_at_thread_exit", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_113, "msvcp140.dll", "_Cnd_wait", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_114, "msvcp140.dll", "_Mtx_destroy_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_115, "msvcp140.dll", "_Mtx_init_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_116, "msvcp140.dll", "_Mtx_lock", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_117, "msvcp140.dll", "_Mtx_unlock", StubReturnKind::Zero);

/// resolve_msvcp140_symbol - Resolver fallback `msvcp140.dll` (118 simbol C++ STL).
pub fn resolve_msvcp140_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ" => (msvcp140_stub_000 as *const ()).addr(),
        "??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z" => (msvcp140_stub_001 as *const ()).addr(),
        "??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z" => (msvcp140_stub_002 as *const ()).addr(),
        "??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z" => (msvcp140_stub_003 as *const ()).addr(),
        "??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ" => (msvcp140_stub_004 as *const ()).addr(),
        "??0?$codecvt@_WDU_Mbstatet@@@std@@QEAA@_K@Z" => (msvcp140_stub_005 as *const ()).addr(),
        "??0_Lockit@std@@QEAA@H@Z" => (msvcp140_stub_006 as *const ()).addr(),
        "??0task_continuation_context@Concurrency@@AEAA@XZ" => (msvcp140_stub_007 as *const ()).addr(),
        "??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_008 as *const ()).addr(),
        "??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_009 as *const ()).addr(),
        "??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_010 as *const ()).addr(),
        "??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_011 as *const ()).addr(),
        "??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_012 as *const ()).addr(),
        "??1_Lockit@std@@QEAA@XZ" => (msvcp140_stub_013 as *const ()).addr(),
        "??4?$_Yarn@D@std@@QEAAAEAV01@PEBD@Z" => (msvcp140_stub_014 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z" => (msvcp140_stub_015 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z" => (msvcp140_stub_016 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z" => (msvcp140_stub_017 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z" => (msvcp140_stub_018 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEBX@Z" => (msvcp140_stub_019 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_J@Z" => (msvcp140_stub_020 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z" => (msvcp140_stub_021 as *const ()).addr(),
        "??Bid@locale@std@@QEAA_KXZ" => (msvcp140_stub_022 as *const ()).addr(),
        "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@" => (msvcp140_stub_023 as *const ()).addr(),
        "??_7?$codecvt@_WDU_Mbstatet@@@std@@6B@" => (msvcp140_stub_024 as *const ()).addr(),
        "??_7_Facet_base@std@@6B@" => (msvcp140_stub_025 as *const ()).addr(),
        "??_7codecvt_base@std@@6B@" => (msvcp140_stub_026 as *const ()).addr(),
        "??_7facet@locale@std@@6B@" => (msvcp140_stub_027 as *const ()).addr(),
        "??_7ios_base@std@@6B@" => (msvcp140_stub_028 as *const ()).addr(),
        "?GetCurrentThreadId@platform@details@Concurrency@@YAJXZ" => (msvcp140_stub_029 as *const ()).addr(),
        "?ReportUnhandledError@_ExceptionHolder@details@Concurrency@@AEAAXXZ" => (msvcp140_stub_030 as *const ()).addr(),
        "?_CallInContext@_ContextCallback@details@Concurrency@@QEBAXV?$function@$$A6AXXZ@std@@_N@Z" => (msvcp140_stub_031 as *const ()).addr(),
        "?_Capture@_ContextCallback@details@Concurrency@@AEAAXXZ" => (msvcp140_stub_032 as *const ()).addr(),
        "?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ" => (msvcp140_stub_033 as *const ()).addr(),
        "?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z" => (msvcp140_stub_034 as *const ()).addr(),
        "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z" => (msvcp140_stub_035 as *const ()).addr(),
        "?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z" => (msvcp140_stub_036 as *const ()).addr(),
        "?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z" => (msvcp140_stub_037 as *const ()).addr(),
        "?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ" => (msvcp140_stub_038 as *const ()).addr(),
        "?_Gninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ" => (msvcp140_stub_039 as *const ()).addr(),
        "?_Incref@facet@locale@std@@UEAAXXZ" => (msvcp140_stub_040 as *const ()).addr(),
        "?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ" => (msvcp140_stub_041 as *const ()).addr(),
        "?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z" => (msvcp140_stub_042 as *const ()).addr(),
        "?_Ios_base_dtor@ios_base@std@@CAXPEAV12@@Z" => (msvcp140_stub_043 as *const ()).addr(),
        "?_Locimp_Addfac@_Locimp@locale@std@@CAXPEAV123@PEAVfacet@23@_K@Z" => (msvcp140_stub_044 as *const ()).addr(),
        "?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ" => (msvcp140_stub_045 as *const ()).addr(),
        "?_LogCancelTask@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_046 as *const ()).addr(),
        "?_LogScheduleTask@_TaskEventLogger@details@Concurrency@@QEAAX_N@Z" => (msvcp140_stub_047 as *const ()).addr(),
        "?_LogTaskCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_048 as *const ()).addr(),
        "?_LogTaskExecutionCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_049 as *const ()).addr(),
        "?_LogWorkItemCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_050 as *const ()).addr(),
        "?_LogWorkItemStarted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_051 as *const ()).addr(),
        "?_New_Locimp@_Locimp@locale@std@@CAPEAV123@AEBV123@@Z" => (msvcp140_stub_052 as *const ()).addr(),
        "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ" => (msvcp140_stub_053 as *const ()).addr(),
        "?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ" => (msvcp140_stub_054 as *const ()).addr(),
        "?_Release_chore@details@Concurrency@@YAXPEAU_Threadpool_chore@12@@Z" => (msvcp140_stub_055 as *const ()).addr(),
        "?_ReportUnobservedException@details@Concurrency@@YAXXZ" => (msvcp140_stub_056 as *const ()).addr(),
        "?_Reset@_ContextCallback@details@Concurrency@@AEAAXXZ" => (msvcp140_stub_057 as *const ()).addr(),
        "?_Rethrow_future_exception@std@@YAXVexception_ptr@1@@Z" => (msvcp140_stub_058 as *const ()).addr(),
        "?_Schedule_chore@details@Concurrency@@YAHPEAU_Threadpool_chore@12@@Z" => (msvcp140_stub_059 as *const ()).addr(),
        "?_Syserror_map@std@@YAPEBDH@Z" => (msvcp140_stub_060 as *const ()).addr(),
        "?_Throw_C_error@std@@YAXH@Z" => (msvcp140_stub_061 as *const ()).addr(),
        "?_Throw_future_error@std@@YAXAEBVerror_code@1@@Z" => (msvcp140_stub_062 as *const ()).addr(),
        "?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ" => (msvcp140_stub_063 as *const ()).addr(),
        "?_XGetLastError@std@@YAXXZ" => (msvcp140_stub_064 as *const ()).addr(),
        "?_Xbad_function_call@std@@YAXXZ" => (msvcp140_stub_065 as *const ()).addr(),
        "?_Xlength_error@std@@YAXPEBD@Z" => (msvcp140_stub_066 as *const ()).addr(),
        "?_Xout_of_range@std@@YAXPEBD@Z" => (msvcp140_stub_067 as *const ()).addr(),
        "?__ExceptionPtrAssign@@YAXPEAXPEBX@Z" => (msvcp140_stub_068 as *const ()).addr(),
        "?__ExceptionPtrCopy@@YAXPEAXPEBX@Z" => (msvcp140_stub_069 as *const ()).addr(),
        "?__ExceptionPtrCreate@@YAXPEAX@Z" => (msvcp140_stub_070 as *const ()).addr(),
        "?__ExceptionPtrCurrentException@@YAXPEAX@Z" => (msvcp140_stub_071 as *const ()).addr(),
        "?__ExceptionPtrDestroy@@YAXPEAX@Z" => (msvcp140_stub_072 as *const ()).addr(),
        "?__ExceptionPtrRethrow@@YAXPEBX@Z" => (msvcp140_stub_073 as *const ()).addr(),
        "?__ExceptionPtrToBool@@YA_NPEBX@Z" => (msvcp140_stub_074 as *const ()).addr(),
        "?always_noconv@codecvt_base@std@@QEBA_NXZ" => (msvcp140_stub_075 as *const ()).addr(),
        "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A" => (msvcp140_stub_076 as *const ()).addr(),
        "?classic@locale@std@@SAAEBV12@XZ" => (msvcp140_stub_077 as *const ()).addr(),
        "?exceptions@ios_base@std@@QEAAXH@Z" => (msvcp140_stub_078 as *const ()).addr(),
        "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ" => (msvcp140_stub_079 as *const ()).addr(),
        "?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ" => (msvcp140_stub_080 as *const ()).addr(),
        "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A" => (msvcp140_stub_081 as *const ()).addr(),
        "?id@?$codecvt@_WDU_Mbstatet@@@std@@2V0locale@2@A" => (msvcp140_stub_082 as *const ()).addr(),
        "?id@?$ctype@D@std@@2V0locale@2@A" => (msvcp140_stub_083 as *const ()).addr(),
        "?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z" => (msvcp140_stub_084 as *const ()).addr(),
        "?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z" => (msvcp140_stub_085 as *const ()).addr(),
        "?in@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_W3AEAPEA_W@Z" => (msvcp140_stub_086 as *const ()).addr(),
        "?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z" => (msvcp140_stub_087 as *const ()).addr(),
        "?out@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEB_W1AEAPEB_WPEAD3AEAPEAD@Z" => (msvcp140_stub_088 as *const ()).addr(),
        "?pubsetbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAPEAV12@PEAD_J@Z" => (msvcp140_stub_089 as *const ()).addr(),
        "?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z" => (msvcp140_stub_090 as *const ()).addr(),
        "?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z" => (msvcp140_stub_091 as *const ()).addr(),
        "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z" => (msvcp140_stub_092 as *const ()).addr(),
        "?seekp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z" => (msvcp140_stub_093 as *const ()).addr(),
        "?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z" => (msvcp140_stub_094 as *const ()).addr(),
        "?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z" => (msvcp140_stub_095 as *const ()).addr(),
        "?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ" => (msvcp140_stub_096 as *const ()).addr(),
        "?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z" => (msvcp140_stub_097 as *const ()).addr(),
        "?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z" => (msvcp140_stub_098 as *const ()).addr(),
        "?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ" => (msvcp140_stub_099 as *const ()).addr(),
        "?tellg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ" => (msvcp140_stub_100 as *const ()).addr(),
        "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ" => (msvcp140_stub_101 as *const ()).addr(),
        "?uncaught_exception@std@@YA_NXZ" => (msvcp140_stub_102 as *const ()).addr(),
        "?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z" => (msvcp140_stub_103 as *const ()).addr(),
        "?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z" => (msvcp140_stub_104 as *const ()).addr(),
        "?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z" => (msvcp140_stub_105 as *const ()).addr(),
        "?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z" => (msvcp140_stub_106 as *const ()).addr(),
        "?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z" => (msvcp140_stub_107 as *const ()).addr(),
        "_Cnd_broadcast" => (msvcp140_stub_108 as *const ()).addr(),
        "_Cnd_destroy_in_situ" => (msvcp140_stub_109 as *const ()).addr(),
        "_Cnd_init_in_situ" => (msvcp140_stub_110 as *const ()).addr(),
        "_Cnd_register_at_thread_exit" => (msvcp140_stub_111 as *const ()).addr(),
        "_Cnd_unregister_at_thread_exit" => (msvcp140_stub_112 as *const ()).addr(),
        "_Cnd_wait" => (msvcp140_stub_113 as *const ()).addr(),
        "_Mtx_destroy_in_situ" => (msvcp140_stub_114 as *const ()).addr(),
        "_Mtx_init_in_situ" => (msvcp140_stub_115 as *const ()).addr(),
        "_Mtx_lock" => (msvcp140_stub_116 as *const ()).addr(),
        "_Mtx_unlock" => (msvcp140_stub_117 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- 6 fallback traced stubs `concrt140.dll` (`FallbackAfterDisk`) ---
define_traced_stub!(concrt140_stub_00, "concrt140.dll", "??1_StructuredTaskCollection@details@Concurrency@@QEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_01, "concrt140.dll", "?Free@Concurrency@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_02, "concrt140.dll", "?_CheckTaskCollection@_UnrealizedChore@details@Concurrency@@IEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_03, "concrt140.dll", "?_GetNumberOfVirtualProcessors@_CurrentScheduler@details@Concurrency@@SAIXZ", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_04, "concrt140.dll", "?_RunAndWait@_StructuredTaskCollection@details@Concurrency@@QEAA?AW4_TaskCollectionStatus@23@PEAV_UnrealizedChore@23@@Z", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_05, "concrt140.dll", "?_Schedule@_StructuredTaskCollection@details@Concurrency@@QEAAXPEAV_UnrealizedChore@23@@Z", StubReturnKind::Zero);

/// resolve_concrt140_symbol - Resolver fallback `concrt140.dll` (6 simbol Concurrency).
pub fn resolve_concrt140_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "??1_StructuredTaskCollection@details@Concurrency@@QEAA@XZ" => (concrt140_stub_00 as *const ()).addr(),
        "?Free@Concurrency@@YAXPEAX@Z" => (concrt140_stub_01 as *const ()).addr(),
        "?_CheckTaskCollection@_UnrealizedChore@details@Concurrency@@IEAAXXZ" => (concrt140_stub_02 as *const ()).addr(),
        "?_GetNumberOfVirtualProcessors@_CurrentScheduler@details@Concurrency@@SAIXZ" => (concrt140_stub_03 as *const ()).addr(),
        "?_RunAndWait@_StructuredTaskCollection@details@Concurrency@@QEAA?AW4_TaskCollectionStatus@23@PEAV_UnrealizedChore@23@@Z" => (concrt140_stub_04 as *const ()).addr(),
        "?_Schedule@_StructuredTaskCollection@details@Concurrency@@QEAAXPEAV_UnrealizedChore@23@@Z" => (concrt140_stub_05 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

