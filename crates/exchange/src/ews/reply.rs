/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use exchange_proto::{
    ews::{
        Operation, ResponseShape, Status,
        envelope::EnvelopeWriter,
        responses::{
            ShapeB,
            attachment::AttachmentInfoMessage,
            availability::GetUserAvailabilityResponse,
            folder::EmptyMessage,
            item::{ItemInfoMessage, UpdateItemMessage},
            mailtips::GetPasswordExpirationDateBody,
            people::{GetPersonaBody, GetUserPhotoBody},
            reminder::{GetRemindersBody, PerformReminderActionBody},
        },
        types::value::M,
    },
    xml::{XmlWrite, XmlWriter},
};
use http_proto::HttpResponse;
use hyper::{Method, StatusCode, body::Bytes, header::ALLOW};
use zstd::{bulk::decompress, zstd_safe::get_frame_content_size};

pub(crate) const EWS_CONTENT_TYPE: &str = "text/xml; charset=utf-8";
const SERVICE_PAGE: &[u8] = b"<HTML lang=\"en\"><HEAD><TITLE>Service</TITLE></HEAD><BODY><H1>Service</H1><P>This is an Exchange Web Services endpoint. Clients send SOAP requests to it with POST.</P></BODY></HTML>";
const SERVICE_PAGE_CONTENT_TYPE: &str = "text/html; charset=UTF-8";
const SCHEMA_CONTENT_TYPE: &str = "text/xml";
const PAGE_CACHE_CONTROL: &str = "private";
const SERVICES_WSDL: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/exchange/ews/services.wsdl.zst"
));
const MESSAGES_XSD: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/exchange/ews/messages.xsd.zst"
));
const TYPES_XSD: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/exchange/ews/types.xsd.zst"
));
const ALLOWED_METHODS: &str = "GET, HEAD, OPTIONS, POST";
pub(crate) const RESPONSE_CAPACITY: usize = 4096;
const OOF_MESSAGE: &str = "ResponseMessage";

pub(crate) fn ews_response(body: Vec<u8>) -> HttpResponse {
    HttpResponse::new(StatusCode::OK)
        .with_content_type(EWS_CONTENT_TYPE)
        .with_binary_body(body)
        .with_no_store()
}

#[derive(Clone, Copy)]
enum PageBody {
    Plain(&'static [u8]),
    Zstd(&'static [u8]),
}

#[derive(Clone, Copy)]
struct EwsPage {
    content_type: &'static str,
    body: PageBody,
}

impl PageBody {
    fn len(self) -> Option<usize> {
        match self {
            PageBody::Plain(body) => Some(body.len()),
            PageBody::Zstd(frame) => get_frame_content_size(frame)
                .ok()
                .flatten()
                .and_then(|len| usize::try_from(len).ok()),
        }
    }

    fn bytes(self) -> Option<Bytes> {
        match self {
            PageBody::Plain(body) => Some(Bytes::from_static(body)),
            PageBody::Zstd(frame) => decompress(frame, self.len()?).ok().map(Bytes::from),
        }
    }
}

impl EwsPage {
    fn of(path: &str) -> Option<Self> {
        hashify::map_ignore_case!(path.as_bytes(), EwsPage,
            "/ews/exchange.asmx" => EwsPage { content_type: SERVICE_PAGE_CONTENT_TYPE, body: PageBody::Plain(SERVICE_PAGE) },
            "/ews/services.wsdl" => EwsPage { content_type: SCHEMA_CONTENT_TYPE, body: PageBody::Zstd(SERVICES_WSDL) },
            "/ews/messages.xsd" => EwsPage { content_type: SCHEMA_CONTENT_TYPE, body: PageBody::Zstd(MESSAGES_XSD) },
            "/ews/types.xsd" => EwsPage { content_type: SCHEMA_CONTENT_TYPE, body: PageBody::Zstd(TYPES_XSD) },
        )
        .copied()
    }

    fn response(self) -> HttpResponse {
        HttpResponse::new(StatusCode::OK)
            .with_content_type(self.content_type)
            .with_cache_control(PAGE_CACHE_CONTROL)
    }
}

pub(crate) fn non_soap_response(method: &Method, path: &str) -> HttpResponse {
    match *method {
        Method::GET | Method::HEAD => {
            let Some(page) = EwsPage::of(path) else {
                return HttpResponse::new(StatusCode::NOT_FOUND);
            };
            let response = if *method == Method::HEAD {
                page.body
                    .len()
                    .map(|len| page.response().with_content_length(len))
            } else {
                page.body
                    .bytes()
                    .map(|body| page.response().with_binary_body(body))
            };
            response.unwrap_or_else(|| HttpResponse::new(StatusCode::INTERNAL_SERVER_ERROR))
        }
        Method::OPTIONS => HttpResponse::new(StatusCode::OK).with_header(ALLOW, ALLOWED_METHODS),
        _ => HttpResponse::new(StatusCode::METHOD_NOT_ALLOWED).with_header(ALLOW, ALLOWED_METHODS),
    }
}

pub(crate) fn write_operation_error(
    envelope: EnvelopeWriter<'_>,
    op: Operation,
    status: &Status<'_>,
) {
    match op.shape() {
        ResponseShape::A => {
            let mut messages = envelope.shape_a(op);
            match op {
                Operation::CreateItem
                | Operation::GetItem
                | Operation::MoveItem
                | Operation::CopyItem
                | Operation::ArchiveItem
                | Operation::UpdateItemInRecoverableItems => {
                    messages.empty_message::<ItemInfoMessage>(status)
                }
                Operation::UpdateItem => messages.empty_message::<UpdateItemMessage>(status),
                Operation::GetAttachment | Operation::CreateAttachment => {
                    messages.empty_message::<AttachmentInfoMessage>(status)
                }
                _ => messages.begin_message(status).finish(),
            }
            messages.finish();
        }
        ResponseShape::B if op == Operation::GetUserPhoto => {
            envelope.body(&ShapeB::<GetUserPhotoBody> {
                op,
                status: status.clone(),
                body: None,
            })
        }
        ResponseShape::B if op == Operation::GetPasswordExpirationDate => {
            envelope.body(&ShapeB::<GetPasswordExpirationDateBody> {
                op,
                status: status.clone(),
                body: None,
            })
        }
        ResponseShape::B if op == Operation::GetPersona => {
            envelope.body(&ShapeB::<GetPersonaBody> {
                op,
                status: status.clone(),
                body: None,
            })
        }
        ResponseShape::B if op == Operation::GetReminders => {
            envelope.body(&ShapeB::<GetRemindersBody> {
                op,
                status: status.clone(),
                body: None,
            })
        }
        ResponseShape::B if op == Operation::PerformReminderAction => {
            envelope.body(&ShapeB::<PerformReminderActionBody> {
                op,
                status: status.clone(),
                body: None,
            })
        }
        ResponseShape::B | ResponseShape::D => envelope.body(&ShapeB::<EmptyMessage> {
            op,
            status: status.clone(),
            body: None,
        }),
        ResponseShape::C => envelope.body(&ShapeCError { op, status }),
    }
}

struct ShapeCError<'s, 'x> {
    op: Operation,
    status: &'s Status<'x>,
}

impl XmlWrite for ShapeCError<'_, '_> {
    fn write(&self, w: &mut XmlWriter<'_>) {
        if self.op == Operation::GetUserAvailability {
            GetUserAvailabilityResponse::default().write(w);
            return;
        }
        let root = self.op.response_root();
        w.start(M, root);
        w.start(M, OOF_MESSAGE)
            .attr("ResponseClass", self.status.class.as_str());
        self.status.write_children(w);
        w.end(M, OOF_MESSAGE);
        w.end(M, root);
    }
}
