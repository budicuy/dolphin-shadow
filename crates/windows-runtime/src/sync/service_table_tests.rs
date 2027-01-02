// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `service_table.rs`.

use super::*;

#[test]
fn service_table_lifecycle_deferred_delete_and_handle_isolation() {
    let mut table = ServiceTable::new();
    let Ok(scm) = table.open_sc_manager() else {
        panic!("open_sc_manager failed");
    };
    assert_eq!(scm.0 & HANDLE_TAG_MASK, SCM_HANDLE_TAG);
    assert_ne!(scm.0 >> 32, 0);

    let Ok(svc1) = table.create_service(
        scm,
        "SampleDrv",
        "Sample Driver",
        SERVICE_KERNEL_DRIVER,
        3,
        r"C:\sample.sys",
    ) else {
        panic!("create_service failed");
    };
    assert_eq!(svc1.0 & HANDLE_TAG_MASK, SVC_HANDLE_TAG);
    assert_ne!(svc1.0, scm.0);
    // Handle SCM tidak boleh diterima sebagai handle service.
    assert_eq!(
        table.query_service_status(ServiceHandle(scm.0)),
        Err(ServiceError::InvalidHandle)
    );
    // Duplikat nama (case-insensitive) ditolak.
    assert_eq!(
        table.create_service(scm, "sampledrv", "", SERVICE_KERNEL_DRIVER, 3, ""),
        Err(ServiceError::AlreadyExists)
    );

    let Ok(svc2) = table.open_service(scm, "SAMPLEDRV") else {
        panic!("open_service failed");
    };
    assert_ne!(svc1, svc2);

    let Ok(started) = table.start_service(svc1) else {
        panic!("start_service failed");
    };
    assert_eq!(started.state, ServiceState::Running);
    let Ok(proc_status) = table.query_service_status_process(svc2, 1234) else {
        panic!("query_service_status_process failed");
    };
    assert_eq!(proc_status.current_state, SERVICE_RUNNING_VALUE);
    assert_eq!(proc_status.process_id, 1234);
    assert_eq!(proc_status.controls_accepted, SERVICE_ACCEPT_STOP);

    assert_eq!(
        table.change_service_config(svc1, SERVICE_NO_CHANGE, 2, Some(r"C:\new.sys")),
        Ok(())
    );
    let Ok(listed) = table.enum_services(scm, 1234) else {
        panic!("enum_services failed");
    };
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, "sampledrv");
    drop(listed);

    assert_eq!(table.delete_service(svc1), Ok(()));
    // Masih bisa di-query selama svc2 terbuka, namun start/open baru ditolak.
    assert!(table.query_service_status(svc2).is_ok());
    assert_eq!(
        table.open_service(scm, "sampledrv"),
        Err(ServiceError::MarkedForDelete)
    );
    assert_eq!(
        table.control_service(svc2, SERVICE_CONTROL_STOP).map(|s| s.current_state),
        Ok(SERVICE_STOPPED_VALUE)
    );
    assert_eq!(table.start_service(svc2), Err(ServiceError::MarkedForDelete));

    assert!(table.close_handle(svc1.0));
    assert!(!table.close_handle(svc1.0));
    // Masih ada svc2.
    assert!(table.query_service_status(svc2).is_ok());
    assert!(table.close_handle(svc2.0));
    // Setelah semua handle ditutup, service benar-benar terhapus.
    assert_eq!(
        table.open_service(scm, "sampledrv"),
        Err(ServiceError::DoesNotExist)
    );
    assert!(table.close_handle(scm.0));
    assert!(!table.close_handle(scm.0));
}
