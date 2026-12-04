use egrio_runtime::{CapabilityKind, CapabilityOperationReport, RuntimeId};
use egrio_service::protocol::{
    protocol_version, ControlEnvelope, ControlErrorCode, ControlRequest, ControlResponse,
};
use egrio_service::session::{
    ControlRequestHandler, ControlServerSession, ControlSessionError, ResponseRouter,
    ServiceConnectionHealth,
};
use uuid::Uuid;

#[test]
fn router_dispatches_by_request_and_rejects_wrong_session() {
    let runtime_id = RuntimeId::from_uuid(Uuid::from_u128(1));
    let session_id = Uuid::from_u128(2);
    let router = ResponseRouter::new(runtime_id, session_id);
    let request_id = Uuid::from_u128(3);
    let mut receiver = router.register(request_id).unwrap();
    router
        .dispatch(ControlEnvelope {
            protocol: protocol_version(),
            request_id,
            runtime_id,
            session_id: Some(session_id),
            body: operated(),
        })
        .unwrap();
    assert!(matches!(
        receiver.try_recv().unwrap().unwrap().envelope.body,
        ControlResponse::Operation(_)
    ));

    let wrong_id = Uuid::from_u128(4);
    let mut wrong = router.register(wrong_id).unwrap();
    assert_eq!(
        router
            .dispatch(ControlEnvelope {
                protocol: protocol_version(),
                request_id: wrong_id,
                runtime_id,
                session_id: Some(Uuid::from_u128(9)),
                body: operated(),
            })
            .unwrap_err(),
        ControlSessionError::InvalidSession
    );
    assert_eq!(
        wrong.try_recv().unwrap().unwrap_err(),
        ControlSessionError::InvalidSession
    );
}

#[cfg(unix)]
#[test]
fn router_drops_response_attachments_on_unknown_cancelled_or_rejected_requests() {
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    use egrio_service::transport::ResponseAttachment;

    let runtime_id = RuntimeId::new();
    let session_id = Uuid::new_v4();
    let router = ResponseRouter::new(runtime_id, session_id);

    // 1. Unknown request id drops attachment immediately.
    let (sent1, mut peer1) = UnixStream::pair().unwrap();
    assert_eq!(
        router
            .dispatch_with_attachment(
                ControlEnvelope {
                    protocol: protocol_version(),
                    request_id: Uuid::new_v4(),
                    runtime_id,
                    session_id: Some(session_id),
                    body: operated(),
                },
                ResponseAttachment::from_descriptor(OwnedFd::from(sent1)),
            )
            .unwrap_err(),
        ControlSessionError::UnknownRequest
    );
    let mut probe = [0u8; 1];
    assert_eq!(peer1.read(&mut probe).unwrap(), 0);

    // 2. Receiver dropped AFTER dispatch closes the attached descriptor.
    let (sent2, mut peer2) = UnixStream::pair().unwrap();
    let req2 = Uuid::new_v4();
    let receiver2 = router.register(req2).unwrap();
    router
        .dispatch_with_attachment(
            ControlEnvelope {
                protocol: protocol_version(),
                request_id: req2,
                runtime_id,
                session_id: Some(session_id),
                body: operated(),
            },
            ResponseAttachment::from_descriptor(OwnedFd::from(sent2)),
        )
        .unwrap();
    drop(receiver2);
    assert_eq!(peer2.read(&mut probe).unwrap(), 0);
}

#[test]
fn disconnect_fails_all_pending_requests() {
    let router = ResponseRouter::new(RuntimeId::new(), Uuid::new_v4());
    let mut receiver = router.register(Uuid::new_v4()).unwrap();
    router.disconnect();
    assert_eq!(router.health(), ServiceConnectionHealth::Disconnected);
    assert_eq!(
        receiver.try_recv().unwrap().unwrap_err(),
        ControlSessionError::Disconnected
    );
    assert_eq!(
        router.register(Uuid::new_v4()).unwrap_err(),
        ControlSessionError::Disconnected
    );
}

#[test]
fn duplicate_registration_preserves_the_original_waiter() {
    let runtime_id = RuntimeId::new();
    let session_id = Uuid::new_v4();
    let request_id = Uuid::new_v4();
    let router = ResponseRouter::new(runtime_id, session_id);
    let mut original = router.register(request_id).unwrap();

    assert_eq!(
        router.register(request_id).unwrap_err(),
        ControlSessionError::DuplicateRequest
    );
    router
        .dispatch(ControlEnvelope {
            protocol: protocol_version(),
            request_id,
            runtime_id,
            session_id: Some(session_id),
            body: operated(),
        })
        .unwrap();

    assert!(matches!(
        original.try_recv().unwrap().unwrap().envelope.body,
        ControlResponse::Operation(_)
    ));
}

fn operated() -> ControlResponse {
    ControlResponse::Operation(CapabilityOperationReport {
        capability: CapabilityKind::PacketCapture,
        changed: false,
        verified: true,
    })
}

fn apply_request() -> ControlRequest {
    ControlRequest::Apply {
        capability: CapabilityKind::PacketCapture,
        settings: serde_json::Value::Null,
    }
}

#[derive(Debug)]
struct ApplyHandler;

impl ControlRequestHandler for ApplyHandler {
    fn handle(
        &self,
        request: ControlRequest,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        match request {
            ControlRequest::Apply {
                capability: CapabilityKind::PacketCapture,
                ..
            } => Ok(operated()),
            _ => Err((ControlErrorCode::UnsupportedMethod, "unsupported".into())),
        }
    }
}

#[test]
fn server_session_binds_hello_then_rejects_wrong_identity() {
    let runtime_id = RuntimeId::new();
    let hello_id = Uuid::new_v4();
    let server = ControlServerSession::new();
    let hello = server.handle(
        ControlEnvelope {
            protocol: protocol_version(),
            request_id: hello_id,
            runtime_id,
            session_id: None,
            body: ControlRequest::Hello,
        },
        &ApplyHandler,
    );
    let session_id = match hello.body {
        ControlResponse::Hello { session_id } => session_id,
        body => panic!("unexpected hello response: {body:?}"),
    };
    assert_eq!(hello.session_id, Some(session_id));

    let applied_response = server.handle(
        ControlEnvelope {
            protocol: protocol_version(),
            request_id: Uuid::new_v4(),
            runtime_id,
            session_id: Some(session_id),
            body: apply_request(),
        },
        &ApplyHandler,
    );
    assert!(matches!(
        applied_response.body,
        ControlResponse::Operation(_)
    ));

    let rejected = server.handle(
        ControlEnvelope {
            protocol: protocol_version(),
            request_id: Uuid::new_v4(),
            runtime_id: RuntimeId::new(),
            session_id: Some(session_id),
            body: apply_request(),
        },
        &ApplyHandler,
    );
    assert!(matches!(
        rejected.body,
        ControlResponse::Error {
            code: ControlErrorCode::InvalidSession,
            ..
        }
    ));
}
