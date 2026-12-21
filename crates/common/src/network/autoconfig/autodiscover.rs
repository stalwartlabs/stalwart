/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{Server, manager::application::Resource};
use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::escape::escape;
use quick_xml::events::Event;
use registry::schema::{enums::ServiceProtocol, structs::Service};
use std::fmt::Write;
use utils::{map::vec_map::VecMap, sanitize_email};

impl Server {
    pub async fn handle_autodiscover_request(
        &self,
        body: Option<Vec<u8>>,
    ) -> trc::Result<Resource<Vec<u8>>> {
        // Obtain parameters
        let request =
            parse_autodiscover_request(body.as_deref().unwrap_or_default()).map_err(|err| {
                trc::ResourceEvent::BadParameters
                    .into_err()
                    .details("Failed to parse autodiscover request")
                    .ctx(trc::Key::Reason, err)
            })?;

        let response = match request.response_schema {
            ResponseSchema::Outlook => build_autodiscover_response(
                &request.email,
                &self.core.network.server_name,
                &self.core.network.info.services,
            )
            .into_bytes(),
            ResponseSchema::Unsupported => PROVIDER_NOT_AVAILABLE_RESPONSE.as_bytes().to_vec(),
        };

        Ok(Resource::new("application/xml; charset=utf-8", response))
    }
}

const OUTLOOK_RESPONSE_SCHEMA: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";

const PROVIDER_NOT_AVAILABLE_RESPONSE: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
    "<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">\n",
    "\t<Response>\n",
    "\t\t<Error>\n",
    "\t\t\t<ErrorCode>601</ErrorCode>\n",
    "\t\t\t<Message>Provider is not available</Message>\n",
    "\t\t\t<DebugData />\n",
    "\t\t</Error>\n",
    "\t</Response>\n",
    "</Autodiscover>\n",
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseSchema {
    Outlook,
    Unsupported,
}

impl ResponseSchema {
    fn parse(value: &str) -> Self {
        if value.trim().eq_ignore_ascii_case(OUTLOOK_RESPONSE_SCHEMA) {
            ResponseSchema::Outlook
        } else {
            ResponseSchema::Unsupported
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct AutodiscoverRequest {
    email: String,
    response_schema: ResponseSchema,
}

#[derive(Clone, Copy)]
enum RequestField {
    EmailAddress,
    ResponseSchema,
}

fn build_autodiscover_response(
    emailaddress: &str,
    default_host: &str,
    services: &VecMap<ServiceProtocol, Service>,
) -> String {
    let emailaddress = escape(emailaddress);

    // Build XML response
    let mut config = String::with_capacity(1024);
    let _ = writeln!(&mut config, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        &mut config,
        "<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">"
    );
    let _ = writeln!(
        &mut config,
        "\t<Response xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\">"
    );
    let _ = writeln!(&mut config, "\t\t<User>");
    let _ = writeln!(
        &mut config,
        "\t\t\t<DisplayName>{emailaddress}</DisplayName>"
    );
    let _ = writeln!(
        &mut config,
        "\t\t\t<AutoDiscoverSMTPAddress>{emailaddress}</AutoDiscoverSMTPAddress>"
    );
    // DeploymentId is a required field of User but we are not a MS Exchange server so use a random value
    let _ = writeln!(
        &mut config,
        "\t\t\t<DeploymentId>644560b8-a1ce-429c-8ace-23395843f701</DeploymentId>"
    );
    let _ = writeln!(&mut config, "\t\t</User>");
    let _ = writeln!(&mut config, "\t\t<Account>");
    let _ = writeln!(&mut config, "\t\t\t<AccountType>email</AccountType>");
    let _ = writeln!(&mut config, "\t\t\t<Action>settings</Action>");
    for (protocol, service) in services {
        let (protocol, ports) = match protocol {
            ServiceProtocol::Imap => ("IMAP", [(993, true), (143, false)]),
            ServiceProtocol::Pop3 => ("POP3", [(995, true), (110, false)]),
            ServiceProtocol::Smtp => ("SMTP", [(465, true), (587, false)]),
            _ => continue,
        };

        // Implicit TLS is listed first so that it is preferred (RFC 8314)
        for (port, is_tls) in ports {
            if is_tls || service.cleartext {
                let server_name = service.hostname.as_deref().unwrap_or(default_host);
                let _ = writeln!(&mut config, "\t\t\t<Protocol>");
                let _ = writeln!(&mut config, "\t\t\t\t<Type>{protocol}</Type>",);
                let _ = writeln!(&mut config, "\t\t\t\t<Server>{server_name}</Server>");
                let _ = writeln!(&mut config, "\t\t\t\t<Port>{port}</Port>");
                let _ = writeln!(&mut config, "\t\t\t\t<LoginName>{emailaddress}</LoginName>");
                let _ = writeln!(&mut config, "\t\t\t\t<AuthRequired>on</AuthRequired>");
                let _ = writeln!(&mut config, "\t\t\t\t<DirectoryPort>0</DirectoryPort>");
                let _ = writeln!(&mut config, "\t\t\t\t<ReferralPort>0</ReferralPort>");
                let (ssl, encryption) = if is_tls {
                    ("on", "SSL")
                } else {
                    ("off", "TLS")
                };
                let _ = writeln!(&mut config, "\t\t\t\t<SSL>{ssl}</SSL>");
                let _ = writeln!(&mut config, "\t\t\t\t<Encryption>{encryption}</Encryption>");
                let _ = writeln!(&mut config, "\t\t\t\t<SPA>off</SPA>");
                let _ = writeln!(&mut config, "\t\t\t</Protocol>");
            }
        }
    }

    let _ = writeln!(&mut config, "\t\t</Account>");
    let _ = writeln!(&mut config, "\t</Response>");
    let _ = writeln!(&mut config, "</Autodiscover>");

    config
}

fn parse_autodiscover_request(bytes: &[u8]) -> Result<AutodiscoverRequest, String> {
    if bytes.is_empty() {
        return Err("Empty request body".to_string());
    }

    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::with_capacity(128);
    let mut value_buf = Vec::with_capacity(128);

    'outer: for tag_name in ["Autodiscover", "Request"] {
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) => {
                    let found_tag_name = e.name();
                    if tag_name.eq_ignore_ascii_case(found_tag_name.into_inner()) {
                        continue 'outer;
                    } else {
                        return Err(format!(
                            "Expected tag {}, found unexpected tag {} at position {}.",
                            tag_name,
                            found_tag_name.into_inner(),
                            reader.buffer_position()
                        ));
                    }
                }
                Ok(Event::Decl(_) | Event::Text(_)) => (),
                Err(e) => {
                    return Err(format!(
                        "Error at position {}: {:?}",
                        reader.buffer_position(),
                        e
                    ));
                }
                Ok(event) => {
                    return Err(format!(
                        "Expected tag {}, found unexpected event {event:?} at position {}.",
                        tag_name,
                        reader.buffer_position()
                    ));
                }
            }
        }
    }

    let mut email = None;
    let mut response_schema = ResponseSchema::Outlook;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let local_name = e.local_name();
                let field =
                    hashify::map_ignore_case!(local_name.into_inner().as_bytes(), RequestField,
                        b"EMailAddress" => RequestField::EmailAddress,
                        b"AcceptableResponseSchema" => RequestField::ResponseSchema,
                    )
                    .copied();

                let value = match reader.read_event_into(&mut value_buf) {
                    Ok(Event::End(_)) => None,
                    Ok(event) => {
                        let value = match event {
                            Event::Text(text) => {
                                Some(text.xml_content(XmlVersion::Implicit1_0).into_owned())
                            }
                            _ => None,
                        };
                        let is_closed = value.is_some()
                            && matches!(
                                reader.read_event_into(&mut value_buf).map_err(|err| {
                                    format!(
                                        "Error at position {}: {:?}",
                                        reader.buffer_position(),
                                        err
                                    )
                                })?,
                                Event::End(_)
                            );
                        if is_closed {
                            value
                        } else {
                            reader
                                .read_to_end_into(e.name(), &mut value_buf)
                                .map_err(|err| {
                                    format!(
                                        "Error at position {}: {:?}",
                                        reader.buffer_position(),
                                        err
                                    )
                                })?;
                            None
                        }
                    }
                    Err(err) => {
                        return Err(format!(
                            "Error at position {}: {:?}",
                            reader.buffer_position(),
                            err
                        ));
                    }
                };

                match (field, value) {
                    (Some(RequestField::EmailAddress), Some(value)) => {
                        email = Some(value);
                    }
                    (Some(RequestField::ResponseSchema), Some(value)) => {
                        response_schema = ResponseSchema::parse(&value);
                    }
                    _ => (),
                }
            }
            Ok(Event::End(_) | Event::Eof) => break,
            Ok(_) => (),
            Err(e) => {
                return Err(format!(
                    "Error at position {}: {:?}",
                    reader.buffer_position(),
                    e
                ));
            }
        }
    }

    match email.as_deref().and_then(sanitize_email) {
        Some(email) => Ok(AutodiscoverRequest {
            email,
            response_schema,
        }),
        None => Err(format!(
            "Expected email address, found unexpected value at position {}.",
            reader.buffer_position()
        )),
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/network/autoconfig/autodiscover/tests.rs"]
mod tests;
