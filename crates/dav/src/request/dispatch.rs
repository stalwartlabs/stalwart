/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::DavRequest;
use crate::{
    DavError, DavMethod, DavResourceName,
    common::{DavQuery, lock::LockRequest, precondition::RootedLocks},
};
use dav_proto::{
    parser::{DavParser, tokenizer::Tokenizer},
    schema::{
        Namespace,
        property::{DavProperty, PrincipalProperty, WebDavProperty},
        request::{Acl, LockInfo, MkCol, PropFind, PropertyUpdate, Report},
        response::{PrincipalSearchProperty, PrincipalSearchPropertySet},
    },
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::Permission;
use types::collection::Collection;

impl DavRequest<'_> {
    pub(super) async fn dispatch(
        &self,
        resource: DavResourceName,
        method: DavMethod,
        body: &[u8],
    ) -> crate::Result<HttpResponse> {
        match method {
            DavMethod::PROPFIND => {
                self.handle_propfind_request(PropFind::parse(&mut Tokenizer::new(body))?)
                    .await
            }
            DavMethod::REPORT => {
                self.dispatch_report(resource, Report::parse(&mut Tokenizer::new(body))?)
                    .await
            }
            DavMethod::GET | DavMethod::HEAD => {
                self.enforce_method(method, resource)?;
                let is_head = matches!(method, DavMethod::HEAD);

                match resource {
                    DavResourceName::Card => self.handle_card_get_request(is_head).await,
                    DavResourceName::Cal => self.handle_calendar_get_request(is_head).await,
                    DavResourceName::File => self.handle_file_get_request(is_head).await,
                    DavResourceName::Scheduling => {
                        self.handle_scheduling_get_request(is_head).await
                    }
                    DavResourceName::Principal => {
                        Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))
                    }
                }
            }
            DavMethod::PUT | DavMethod::POST | DavMethod::PATCH => {
                self.enforce_method(method, resource)?;

                match resource {
                    DavResourceName::Card => self.handle_card_update_request(body).await,
                    DavResourceName::Cal => self.handle_calendar_update_request(body).await,
                    DavResourceName::File => self.handle_file_update_request(body).await,
                    DavResourceName::Scheduling => self.handle_scheduling_post_request(body).await,
                    DavResourceName::Principal => {
                        Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))
                    }
                }
            }
            DavMethod::DELETE => {
                self.enforce_method(method, resource)?;
                let mut rooted_locks = RootedLocks::default();

                let response = match resource {
                    DavResourceName::Card => {
                        self.handle_card_delete_request(&mut rooted_locks).await
                    }
                    DavResourceName::Cal => {
                        self.handle_calendar_delete_request(&mut rooted_locks).await
                    }
                    DavResourceName::File => {
                        self.handle_file_delete_request(&mut rooted_locks).await
                    }
                    DavResourceName::Scheduling => self.handle_scheduling_delete_request().await,
                    DavResourceName::Principal => {
                        Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))
                    }
                }?;
                if response.status().is_success() {
                    self.release_rooted_locks(rooted_locks).await;
                }

                Ok(response)
            }
            DavMethod::PROPPATCH => {
                let request = PropertyUpdate::parse(&mut Tokenizer::new(body))?;
                self.enforce_method(method, resource)?;

                match resource {
                    DavResourceName::Card => self.handle_card_proppatch_request(request).await,
                    DavResourceName::Cal => self.handle_calendar_proppatch_request(request).await,
                    DavResourceName::File => self.handle_file_proppatch_request(request).await,
                    DavResourceName::Scheduling => {
                        self.handle_scheduling_proppatch_request(request).await
                    }
                    DavResourceName::Principal => {
                        Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))
                    }
                }
            }
            DavMethod::MKCOL => {
                let request = if !body.is_empty() {
                    Some(MkCol::parse(&mut Tokenizer::new(body))?)
                } else {
                    None
                };
                self.enforce_method(method, resource)?;

                match resource {
                    DavResourceName::Card => self.handle_card_mkcol_request(request).await,
                    DavResourceName::Cal => self.handle_calendar_mkcol_request(request).await,
                    DavResourceName::File => self.handle_file_mkcol_request(request).await,
                    DavResourceName::Principal | DavResourceName::Scheduling => {
                        Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))
                    }
                }
            }
            DavMethod::MKCALENDAR => {
                self.enforce_method(method, resource)?;
                self.handle_calendar_mkcol_request(Some(MkCol::parse(&mut Tokenizer::new(body))?))
                    .await
            }
            DavMethod::COPY | DavMethod::MOVE => {
                self.enforce_method(method, resource)?;
                let is_move = matches!(method, DavMethod::MOVE);
                let mut rooted_locks = RootedLocks::default();

                let response = match resource {
                    DavResourceName::Card => {
                        Box::pin(self.handle_card_copy_move_request(is_move, &mut rooted_locks))
                            .await
                    }
                    DavResourceName::Cal => {
                        Box::pin(self.handle_calendar_copy_move_request(is_move, &mut rooted_locks))
                            .await
                    }
                    DavResourceName::File => {
                        Box::pin(self.handle_file_copy_move_request(is_move, &mut rooted_locks))
                            .await
                    }
                    DavResourceName::Principal | DavResourceName::Scheduling => {
                        Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))
                    }
                }?;
                if response.status().is_success() {
                    self.release_rooted_locks(rooted_locks).await;
                }

                Ok(response)
            }
            DavMethod::LOCK => {
                self.enforce_method(method, resource)?;
                self.handle_lock_request(if !body.is_empty() {
                    LockRequest::Lock(LockInfo::parse(&mut Tokenizer::new(body))?)
                } else {
                    LockRequest::Refresh
                })
                .await
            }
            DavMethod::UNLOCK => {
                self.enforce_method(method, resource)?;
                self.handle_lock_request(LockRequest::Unlock).await
            }
            DavMethod::ACL => {
                self.enforce_method(method, resource)?;
                self.handle_acl_request(Acl::parse(&mut Tokenizer::new(body))?)
                    .await
            }
            DavMethod::OPTIONS => Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED)),
        }
    }

    async fn dispatch_report(
        &self,
        resource: DavResourceName,
        report: Report,
    ) -> crate::Result<HttpResponse> {
        match report {
            Report::SyncCollection(report) => {
                self.enforce_permission(Permission::DavSyncCollection)?;
                let uri = self.request_uri().await?;
                if resource == DavResourceName::Principal {
                    return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
                }
                self.enforce_propfind_permission(uri.collection)?;
                self.handle_dav_query(DavQuery::changes(uri, report, self.headers))
                    .await
            }
            Report::AclPrincipalPropSet(report) => {
                self.enforce_permission(Permission::DavPrincipalAcl)?;
                self.handle_acl_prop_set(report).await
            }
            Report::PrincipalMatch(report) => {
                self.enforce_permission(Permission::DavPrincipalMatch)?;
                self.handle_principal_match(report).await
            }
            Report::PrincipalPropertySearch(report) => {
                if resource != DavResourceName::Principal {
                    return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
                }
                self.enforce_permission(Permission::DavPrincipalSearch)?;
                self.handle_principal_property_search(report).await
            }
            Report::PrincipalSearchPropertySet => {
                if resource != DavResourceName::Principal {
                    return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
                }
                self.enforce_permission(Permission::DavPrincipalSearchPropSet)?;

                Ok(HttpResponse::new(StatusCode::OK).with_xml_body(
                    PrincipalSearchPropertySet::new(vec![
                        PrincipalSearchProperty::new(
                            WebDavProperty::DisplayName,
                            "Account or Group name",
                        ),
                        PrincipalSearchProperty::new(
                            DavProperty::Principal(PrincipalProperty::CalendarUserAddressSet),
                            "Calendar user address",
                        ),
                        PrincipalSearchProperty::new(
                            DavProperty::Principal(PrincipalProperty::CalendarUserType),
                            "Calendar user type",
                        ),
                    ])
                    .with_namespace(Namespace::CalDav)
                    .to_xml(),
                ))
            }
            Report::AddressbookQuery(report) => {
                self.enforce_permission(Permission::DavCardQuery)?;
                self.handle_card_query_request(report).await
            }
            Report::AddressbookMultiGet(report) => {
                self.enforce_permission(Permission::DavCardMultiGet)?;
                self.handle_dav_query(DavQuery::multiget(
                    report,
                    Collection::AddressBook,
                    self.headers,
                ))
                .await
            }
            Report::CalendarQuery(report) => {
                self.enforce_permission(Permission::DavCalQuery)?;
                self.handle_calendar_query_request(report).await
            }
            Report::CalendarMultiGet(report) => {
                self.enforce_permission(Permission::DavCalMultiGet)?;
                self.handle_dav_query(DavQuery::multiget(
                    report,
                    if resource == DavResourceName::Scheduling {
                        Collection::CalendarEventNotification
                    } else {
                        Collection::Calendar
                    },
                    self.headers,
                ))
                .await
            }
            Report::FreeBusyQuery(report) => {
                self.enforce_permission(Permission::DavCalFreeBusyQuery)?;
                self.handle_calendar_freebusy_request(report).await
            }
            Report::ExpandProperty(report) => {
                let uri = self.request_uri().await?;
                self.enforce_permission(Permission::DavExpandProperty)?;
                if matches!(
                    resource,
                    DavResourceName::Principal | DavResourceName::Scheduling
                ) {
                    return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
                }
                self.enforce_propfind_permission(uri.collection)?;
                self.handle_dav_query(DavQuery::expand(uri, report, self.headers))
                    .await
            }
        }
    }
}
