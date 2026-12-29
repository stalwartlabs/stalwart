/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use calcard::icalendar::{
    ArchivedICalendarComponent, ArchivedICalendarParameterName, ArchivedICalendarProperty,
    ICalendar,
};
use common::{
    ArchivedDavName, GroupwareResources, Server,
    auth::{AccessToken, AccountInfo, BuildAccessToken},
    brand::{BrandScope, ResolvedBrand, email::EmailLogo},
    config::groupware::CalendarTemplateVariable,
    ipc::{CalendarAlert, PushNotification},
    network::{ServerInstance, stream::NullIo},
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        ArchivedCalendarEvent, ArchivedCalendarEventContent, CalendarEvent, CalendarEventContent,
        EVENT_DRAFT,
        alarm::{
            AlarmId, AlarmTarget, TriggeredAlarm, alerts::DefaultAlerts,
            planner::EventAlarmPlanner, schedule::EventAlarmUsers,
        },
        attendee_view::AttendeeView,
        expand::RecurrenceKey,
        identity::ParticipantIdentityAddresses,
        index::ICalendarObjectUid,
        privacy::{EventPrivacy, EventViewer},
        rights::EventAcl,
    },
    scheduling::{
        ItipTime, ItipTimeKind, ItipValue,
        format::{DateStyle, TextFormatter, hyperlink},
    },
    strip_mailto_scheme,
};
use mail_builder::{
    MessageBuilder,
    headers::{HeaderType, content_type::ContentType},
    mime::{BodyPart, MimePart},
};
use mail_parser::decoders::html::html_to_text;
use registry::{
    schema::{
        enums::Permission,
        structs::{TaskCalendarAlarmEmail, TaskCalendarAlarmNotification, TaskStatus},
    },
    types::EnumImpl,
};
use smtp::{
    core::{Session, SessionData},
    inbound::data::MessageOrigin,
};
use smtp_proto::{MailFrom, RcptTo};
use std::{sync::Arc, time::Duration};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, now, serialize::rkyv_deserialize},
};
use trc::{AddContext, TaskManagerEvent};
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
};
use utils::{sanitize_email, template::Variables};

use crate::task_manager::{
    outcome::Outcome,
    tasks::{SmtpRejection, logo_part},
};

const ALARM_GRACE: i64 = 86400;
const ALARM_EXPIRED: &str = "Alarm expired before it could be delivered";
const DEFAULT_ALARM_SENDER_NAME: &str = "Stalwart Calendar";

pub(crate) trait SendAlarmTask: Sync + Send {
    fn send_display_alarm(
        &self,
        task: &TaskCalendarAlarmNotification,
    ) -> impl Future<Output = Outcome> + Send;

    fn send_email_alarm(
        &self,
        task: &TaskCalendarAlarmEmail,
        server_instance: Arc<ServerInstance>,
    ) -> impl Future<Output = Outcome> + Send;
}

impl SendAlarmTask for Server {
    async fn send_display_alarm(&self, task: &TaskCalendarAlarmNotification) -> Outcome {
        match send_display_alarm(self, task).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .document_id(task.document_id.document_id())
                        .caused_by(trc::location!())
                        .details("Failed to process display alarm")
                );
                result
            }
        }
    }

    async fn send_email_alarm(
        &self,
        task: &TaskCalendarAlarmEmail,
        server_instance: Arc<ServerInstance>,
    ) -> Outcome {
        match send_email_alarm(self, task, server_instance).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .document_id(task.document_id.document_id())
                        .caused_by(trc::location!())
                        .details("Failed to process e-mail alarm")
                );
                result
            }
        }
    }
}

async fn send_email_alarm(
    server: &Server,
    task: &TaskCalendarAlarmEmail,
    server_instance: Arc<ServerInstance>,
) -> trc::Result<Outcome> {
    let account_id = task.account_id.document_id();
    let document_id = task.document_id.document_id();
    let target_id = task
        .target_account_id
        .map_or(account_id, |id| id.document_id());
    let fired = FiredAlarm::new(&task.status);
    let Some((meta_, event_)) = fetch_alarm_event(server, account_id, document_id).await? else {
        return Ok(Outcome::Obsolete("Calendar event no longer exists"));
    };
    let meta = meta_
        .unarchive::<CalendarEvent>()
        .caused_by(trc::location!())?;
    let event = event_
        .unarchive::<CalendarEventContent>()
        .caused_by(trc::location!())?;
    let mut alarm = AlarmContext::new(server, account_id, document_id, target_id, meta).await?;
    if let Some(reason) = alarm
        .skip_reason(server, Some(Permission::CalendarAlarmsSend))
        .await?
    {
        return alarm.skip(server, event, fired, reason).await;
    }
    if fired.is_expired() {
        return alarm.skip(server, event, fired, ALARM_EXPIRED).await;
    }
    let account_info = server
        .account_info(target_id)
        .await
        .caused_by(trc::location!())?;
    if account_info.name().is_empty() {
        trc::event!(
            Calendar(trc::CalendarEvent::AlarmFailed),
            Reason = "Account does not have any email addresses",
            AccountId = account_id,
            DocumentId = document_id,
        );
        return alarm.build_next(server, event, fired).await;
    }
    let recurrence_key = task
        .recurrence_id
        .and_then(RecurrenceKey::from_recurrence_id)
        .map(RecurrenceKey::prefix);
    let alarm_id = AlarmId::from_task_id(task.alarm_id);
    let defaults = alarm.defaults(server, event, alarm_id).await?;
    let Some(triggered) =
        alarm.triggered(event, &defaults, alarm_id, task.event_id, recurrence_key)
    else {
        return alarm.build_next(server, event, fired).await;
    };
    if triggered
        .acknowledged()
        .is_some_and(|acknowledged| acknowledged >= fired.alarm_time)
    {
        return alarm
            .skip(server, event, fired, "Alarm was acknowledged")
            .await;
    }
    let event_account_info = if target_id == account_id {
        None
    } else {
        Some(
            server
                .account_info(account_id)
                .await
                .caused_by(trc::location!())?,
        )
    };
    let attendees = alarm.attendee_list(server, &account_info, event).await?;

    let account_main_email = account_info.name();
    let account_main_domain = account_main_email.rsplit('@').next().unwrap_or("localhost");
    let logo_cid = format!("logo.{}@{account_main_domain}", now());
    let brand = server
        .brand(BrandScope::Account(account_info.account().account_id()))
        .await
        .caused_by(trc::location!())?;
    let mail = AlarmMail {
        task,
        meta,
        event,
        component: triggered.component(),
        attendees: &attendees,
        recipient: &account_info,
        event_account: event_account_info.as_ref().unwrap_or(&account_info),
    };
    let Some(tpl) = mail.render(server, &brand, &logo_cid).await? else {
        return alarm.build_next(server, event, fired).await;
    };
    let txt_body = html_to_text(&tpl.body);

    let logo = logo_part(&tpl.logo, &logo_cid);

    let mail_from = if let Some(from_email) = &server.core.groupware.alarms_from_email {
        from_email.to_string()
    } else {
        format!("calendar-notification@{account_main_domain}")
    };
    let message = MessageBuilder::new()
        .from((
            alarm_sender_name(
                server,
                brand.texts(account_info.locale().as_str()).display_name,
            ),
            mail_from.as_str(),
        ))
        .header("To", HeaderType::Text(tpl.to.as_str().into()))
        .header("Auto-Submitted", HeaderType::Text("auto-generated".into()))
        .header("Reply-To", HeaderType::Text(account_main_email.into()))
        .message_id(server.core.network.message_id())
        .subject(tpl.subject)
        .body(MimePart::new(
            ContentType::new("multipart/related"),
            BodyPart::Multipart(
                [MimePart::new(
                    ContentType::new("multipart/alternative"),
                    BodyPart::Multipart(vec![
                        MimePart::new(
                            ContentType::new("text/plain"),
                            BodyPart::Text(txt_body.into()),
                        ),
                        MimePart::new(
                            ContentType::new("text/html"),
                            BodyPart::Text(tpl.body.into()),
                        ),
                    ]),
                )]
                .into_iter()
                .chain(logo)
                .collect(),
            ),
        ))
        .write_to_vec()
        .unwrap_or_default();

    let server_ = server.clone();
    let mail_from = account_main_email.to_string();
    let to = tpl.to;
    let result = tokio::spawn(async move {
        let mut session = Session::<NullIo>::local(
            server_,
            server_instance,
            SessionData::local(account_info, None, vec![], vec![], 0),
        );

        let _ = session
            .handle_mail_from(MailFrom {
                address: mail_from.into(),
                ..Default::default()
            })
            .await;
        if let Some(error) = session.has_failed() {
            return Err(SmtpRejection::new("MAIL-FROM", &error));
        }

        session.params.rcpt_errors_wait = Duration::from_secs(0);
        let _ = session
            .handle_rcpt_to(RcptTo {
                address: to.into(),
                ..Default::default()
            })
            .await;
        if let Some(error) = session.has_failed() {
            return Err(SmtpRejection::new("RCPT-TO", &error));
        }

        session.data.message = message;
        let response = session.queue_message(MessageOrigin::Internal).await;
        if let smtp::core::State::Accepted(queue_id) = session.state {
            Ok(queue_id)
        } else {
            Err(SmtpRejection::new("DATA", &response.reason()))
        }
    })
    .await;

    match result {
        Ok(Ok(queue_id)) => {
            trc::event!(
                Calendar(trc::CalendarEvent::AlarmSent),
                AccountId = account_id,
                DocumentId = document_id,
                QueueId = queue_id,
            );
        }
        Ok(Err(rejection)) => {
            trc::event!(
                Calendar(trc::CalendarEvent::AlarmFailed),
                AccountId = account_id,
                DocumentId = document_id,
                Reason = rejection.reason.clone(),
            );
            if rejection.is_temporary {
                return Ok(Outcome::transient(rejection.reason));
            }
        }
        Err(_) => {
            trc::event!(
                Server(trc::ServerEvent::ThreadError),
                Details = "Join Error",
                AccountId = account_id,
                DocumentId = document_id,
                CausedBy = trc::location!(),
            );
            return Ok(Outcome::transient("Thread join error"));
        }
    }

    alarm.build_next(server, event, fired).await
}

async fn send_display_alarm(
    server: &Server,
    task: &TaskCalendarAlarmNotification,
) -> trc::Result<Outcome> {
    let account_id = task.account_id.document_id();
    let document_id = task.document_id.document_id();
    let target_id = task
        .target_account_id
        .map_or(account_id, |id| id.document_id());
    let fired = FiredAlarm::new(&task.status);
    let Some((meta_, event_)) = fetch_alarm_event(server, account_id, document_id).await? else {
        return Ok(Outcome::Obsolete("Calendar event no longer exists"));
    };
    let meta = meta_
        .unarchive::<CalendarEvent>()
        .caused_by(trc::location!())?;
    let event = event_
        .unarchive::<CalendarEventContent>()
        .caused_by(trc::location!())?;
    let mut alarm = AlarmContext::new(server, account_id, document_id, target_id, meta).await?;
    if let Some(reason) = alarm.skip_reason(server, None).await? {
        return alarm.skip(server, event, fired, reason).await;
    }
    if fired.is_expired() {
        return alarm.skip(server, event, fired, ALARM_EXPIRED).await;
    }
    let recurrence_key = task
        .recurrence_id
        .and_then(RecurrenceKey::from_recurrence_id)
        .map(RecurrenceKey::prefix);
    let alarm_id = AlarmId::from_task_id(task.alarm_id);
    let defaults = alarm.defaults(server, event, alarm_id).await?;
    let Some(triggered) =
        alarm.triggered(event, &defaults, alarm_id, task.event_id, recurrence_key)
    else {
        return alarm.build_next(server, event, fired).await;
    };
    if triggered
        .acknowledged()
        .is_some_and(|acknowledged| acknowledged >= fired.alarm_time)
    {
        return alarm
            .skip(server, event, fired, "Alarm was acknowledged")
            .await;
    }

    let alert_id = match alarm_id {
        Some(alarm_id) => event
            .alert_id(
                alarm.target,
                alarm_id,
                task.event_id as u16,
                recurrence_key,
                &defaults,
            )
            .caused_by(trc::location!())?,
        None => None,
    };
    let Some(alert_id) = alert_id else {
        return alarm.build_next(server, event, fired).await;
    };
    server
        .broadcast_push_notification(PushNotification::CalendarAlert(CalendarAlert {
            account_id: target_id,
            event_account_id: account_id,
            event_id: document_id,
            recurrence_id: task.recurrence_id,
            uid: event
                .unfiltered()
                .event
                .object_uid()
                .unwrap_or_default()
                .to_string(),
            alert_id,
        }))
        .await;

    alarm.build_next(server, event, fired).await
}

struct AlarmContext<'x> {
    account_id: u32,
    document_id: u32,
    target_id: u32,
    target: AlarmTarget,
    meta: &'x ArchivedCalendarEvent,
    calendar_ids: Vec<u32>,
    access_token: AccessToken,
    shared_resources: Option<Arc<GroupwareResources>>,
    planner: EventAlarmPlanner<'x>,
}

impl<'x> AlarmContext<'x> {
    async fn new(
        server: &'x Server,
        account_id: u32,
        document_id: u32,
        target_id: u32,
        meta: &'x ArchivedCalendarEvent,
    ) -> trc::Result<Self> {
        let access_token = server
            .access_token(target_id)
            .await
            .caused_by(trc::location!())?
            .build();
        let shared_resources = if access_token.is_member(account_id) {
            None
        } else {
            Some(
                server
                    .fetch_groupware_resources(target_id, account_id, SyncCollection::Calendar)
                    .await
                    .caused_by(trc::location!())?,
            )
        };
        let mut planner = EventAlarmPlanner::new(server, account_id);
        if let Some(resources) = &shared_resources {
            planner = planner.with_resources(resources.clone());
        }
        Ok(AlarmContext {
            account_id,
            document_id,
            target_id,
            target: AlarmTarget::for_account(account_id, target_id),
            meta,
            calendar_ids: meta.names.iter().map(ArchivedDavName::parent_id).collect(),
            access_token,
            shared_resources,
            planner,
        })
    }

    async fn skip_reason(
        &mut self,
        server: &Server,
        permission: Option<Permission>,
    ) -> trc::Result<Option<&'static str>> {
        if !server.core.groupware.alarms_enabled {
            return Ok(Some("Calendar alarms are disabled"));
        }
        if self.meta.flags & EVENT_DRAFT != 0 {
            return Ok(Some("Calendar event is a draft"));
        }
        if !self
            .planner
            .default_alerts
            .is_subscribed(
                server,
                self.account_id,
                self.target_id,
                self.calendar_ids.iter().copied(),
            )
            .await
            .caused_by(trc::location!())?
        {
            return Ok(Some("User is not subscribed to the calendar"));
        }
        if permission.is_some_and(|permission| !self.access_token.has_permission(permission)) {
            return Ok(Some(
                "Account does not have permission to send calendar alarms",
            ));
        }
        let Some(resources) = &self.shared_resources else {
            return Ok(None);
        };
        if EventPrivacy::from_flags(self.meta.flags.to_native()) != EventPrivacy::Public {
            return Ok(Some("Calendar event is not public"));
        }
        if self.calendar_ids.iter().any(|calendar_id| {
            resources.has_access_to_container(&self.access_token, *calendar_id, Acl::ReadItems)
        }) {
            Ok(None)
        } else {
            Ok(Some("User no longer has access to the calendar"))
        }
    }

    async fn skip(
        &mut self,
        server: &Server,
        event: &ArchivedCalendarEventContent,
        fired: FiredAlarm,
        reason: &'static str,
    ) -> trc::Result<Outcome> {
        trc::event!(
            Calendar(trc::CalendarEvent::AlarmSkipped),
            Reason = reason,
            AccountId = self.account_id,
            DocumentId = self.document_id,
        );
        self.build_next(server, event, fired).await
    }

    async fn defaults(
        &mut self,
        server: &Server,
        event: &ArchivedCalendarEventContent,
        alarm_id: Option<AlarmId>,
    ) -> trc::Result<DefaultAlerts> {
        if alarm_id.is_some_and(AlarmId::is_default) {
            self.planner
                .default_alerts
                .resolve_for_content(
                    server,
                    self.account_id,
                    self.target_id,
                    event,
                    self.calendar_ids.iter().copied(),
                )
                .await
                .caused_by(trc::location!())
        } else {
            Ok(DefaultAlerts::disabled())
        }
    }

    fn triggered<'y>(
        &self,
        event: &'y ArchivedCalendarEventContent,
        defaults: &'y DefaultAlerts,
        alarm_id: Option<AlarmId>,
        event_id: u64,
        recurrence_key: Option<u32>,
    ) -> Option<TriggeredAlarm<'y>> {
        let triggered = alarm_id.and_then(|alarm_id| {
            event.triggered_alarm(
                self.target,
                alarm_id,
                event_id as u16,
                recurrence_key,
                defaults,
            )
        });
        if triggered.is_none() {
            trc::event!(
                TaskManager(TaskManagerEvent::MetadataNotFound),
                Details = "Calendar Alarm component not found",
                AccountId = self.account_id,
                DocumentId = self.document_id,
            );
        }
        triggered
    }

    async fn attendee_list(
        &self,
        server: &Server,
        account_info: &AccountInfo,
        event: &ArchivedCalendarEventContent,
    ) -> trc::Result<AttendeeView> {
        let Some(resources) = self.shared_resources.as_ref() else {
            return Ok(AttendeeView::All);
        };
        let acl = EventAcl::for_calendars(
            resources,
            &self.access_token,
            self.calendar_ids.iter().copied(),
        );
        if !AttendeeView::is_restricted(self.meta.flags.to_native(), EventViewer::Sharee, &acl) {
            return Ok(AttendeeView::All);
        }
        let identities = server
            .identity_addresses(self.target_id, account_info)
            .await
            .caused_by(trc::location!())?;
        let ical = rkyv_deserialize::<_, ICalendar>(&event.unfiltered().event)
            .caused_by(trc::location!())?;
        Ok(AttendeeView::resolve(&acl, identities, &ical))
    }

    async fn build_next(
        &mut self,
        server: &Server,
        event: &ArchivedCalendarEventContent,
        fired: FiredAlarm,
    ) -> trc::Result<Outcome> {
        let users = EventAlarmUsers::for_target(self.account_id, event, self.target)?
            .with_event_flags(self.meta.flags.to_native());
        let now = now() as i64;
        let start_time = fired
            .alarm_time
            .min(now)
            .max(now + server.core.groupware.alarms_minimum_interval);
        let next_alarm = self
            .planner
            .next_from(start_time, &users, event.unfiltered(), &self.calendar_ids)
            .await?
            .into_alarm();

        Ok(match next_alarm {
            Some(next_alarm) => {
                Outcome::Replace(next_alarm.build_write_ops(self.account_id, self.document_id))
            }
            None => Outcome::done(),
        })
    }
}

async fn fetch_alarm_event(
    server: &Server,
    account_id: u32,
    document_id: u32,
) -> trc::Result<Option<(Archive<ArchiveBytes>, Archive<ArchiveBytes>)>> {
    let (Some(meta), Some(event)) = (
        server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::CalendarEvent,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?,
        server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?,
    ) else {
        trc::event!(
            TaskManager(TaskManagerEvent::MetadataNotFound),
            Details = "Calendar Event metadata not found",
            AccountId = account_id,
            DocumentId = document_id,
        );
        return Ok(None);
    };
    Ok(Some((meta, event)))
}

#[derive(Debug, Clone, Copy)]
struct FiredAlarm {
    alarm_time: i64,
}

impl FiredAlarm {
    fn new(status: &TaskStatus) -> Self {
        FiredAlarm {
            alarm_time: match status {
                TaskStatus::Pending(pending) => pending.due.timestamp(),
                TaskStatus::Retry(retry) | TaskStatus::Stalled(retry) => {
                    retry.first_failed_at.timestamp()
                }
                TaskStatus::Failed(_) => now() as i64,
            },
        }
    }

    fn is_expired(&self) -> bool {
        now() as i64 > self.alarm_time.saturating_add(ALARM_GRACE)
    }
}

struct Details {
    to: String,
    subject: String,
    body: String,
    logo: EmailLogo,
}

struct AlarmMail<'x> {
    task: &'x TaskCalendarAlarmEmail,
    meta: &'x ArchivedCalendarEvent,
    event: &'x ArchivedCalendarEventContent,
    component: Option<&'x ArchivedICalendarComponent>,
    attendees: &'x AttendeeView,
    recipient: &'x AccountInfo,
    event_account: &'x AccountInfo,
}

impl AlarmMail<'_> {
    async fn render(
        &self,
        server: &Server,
        brand: &ResolvedBrand,
        logo_cid: &str,
    ) -> trc::Result<Option<Details>> {
        let AlarmMail {
            task,
            meta,
            event,
            component,
            attendees,
            recipient,
            event_account,
        } = self;
        let account_id = task.account_id.document_id();
        let document_id = task.document_id.document_id();
        let Some(event_component) = event
            .unfiltered()
            .event
            .components
            .get(task.event_id as usize)
        else {
            trc::event!(
                TaskManager(TaskManagerEvent::MetadataNotFound),
                Details = "Calendar Alarm component not found",
                AccountId = account_id,
                DocumentId = document_id,
            );
            return Ok(None);
        };

        let webcal_uri = match meta.webcal_uri(server, event_account).await {
            Ok(uri) => uri,
            Err(err) => {
                trc::error!(
                    err.account_id(account_id)
                        .document_id(document_id)
                        .caused_by(trc::location!())
                        .details("Failed to generate webcal URI")
                );
                String::from("#")
            }
        };

        let mut summary = None;
        let mut description = None;
        let mut rcpt_to = None;
        let mut location = None;
        let mut conference = None;
        let mut organizer = None;
        let mut guests = vec![];

        for entry in component
            .iter()
            .flat_map(|component| component.entries.iter())
        {
            match &entry.name {
                ArchivedICalendarProperty::Summary => {
                    summary = entry.values.first().and_then(|v| v.as_text());
                }
                ArchivedICalendarProperty::Description => {
                    description = entry.values.first().and_then(|v| v.as_text());
                }
                ArchivedICalendarProperty::Attendee => {
                    rcpt_to = entry
                        .values
                        .first()
                        .and_then(|v| v.as_text())
                        .map(strip_mailto_scheme)
                        .and_then(sanitize_email);
                }
                _ => {}
            }
        }

        for entry in event_component.entries.iter() {
            match &entry.name {
                ArchivedICalendarProperty::Summary if summary.is_none() => {
                    summary = entry.values.first().and_then(|v| v.as_text());
                }
                ArchivedICalendarProperty::Description if description.is_none() => {
                    description = entry.values.first().and_then(|v| v.as_text());
                }
                ArchivedICalendarProperty::Location => {
                    location = entry.values.first().and_then(|v| v.as_text());
                }
                ArchivedICalendarProperty::Conference if conference.is_none() => {
                    conference = entry.values.first().and_then(|v| v.as_text());
                }
                ArchivedICalendarProperty::Attendee if !attendees.includes(entry) => {}
                ArchivedICalendarProperty::Organizer | ArchivedICalendarProperty::Attendee => {
                    let email = entry
                        .values
                        .first()
                        .and_then(|v| v.as_text())
                        .map(strip_mailto_scheme);
                    let name = entry.params.iter().find_map(|param| {
                        if let ArchivedICalendarParameterName::Cn = param.name {
                            param.value.as_text()
                        } else {
                            None
                        }
                    });

                    if email.is_some() || name.is_some() {
                        if matches!(entry.name, ArchivedICalendarProperty::Organizer) {
                            organizer = Some((email, name));
                        } else {
                            guests.push((email, name));
                        }
                    }
                }
                _ => {}
            }
        }

        let rcpt_to = if let Some(rcpt_to) = rcpt_to {
            if server.core.groupware.alarms_allow_external_recipients
                || recipient.addresses().contains(&rcpt_to)
            {
                rcpt_to
            } else {
                trc::event!(
                    Calendar(trc::CalendarEvent::AlarmRecipientOverride),
                    Reason = "External recipient not allowed for calendar alarms",
                    Address = rcpt_to,
                    AccountId = account_id,
                    DocumentId = document_id,
                );

                recipient.name().to_string()
            }
        } else {
            recipient.name().to_string()
        };

        let template = &server.core.groupware.alarms_template;
        let formatter = TextFormatter::new(recipient.locale().as_str())?;
        let locale = formatter.locale;

        let start = formatter.field_to_string(
            &ItipValue::Time(ItipTime {
                start: task.event_start.timestamp(),
                tz_id: task.event_start_tz as u16,
                kind: ItipTimeKind::DateTime,
            }),
            DateStyle::Short,
        );
        let end = formatter.field_to_string(
            &ItipValue::Time(ItipTime {
                start: task.event_end.timestamp(),
                tz_id: task.event_end_tz as u16,
                kind: ItipTimeKind::DateTime,
            }),
            DateStyle::Short,
        );
        let subject = format!(
            "{}: {} @ {}",
            locale.calendar_alarm_subject_prefix,
            summary.or(description).unwrap_or("No Subject"),
            start
        );
        let organizer = organizer
            .map(|(email, name)| match (email, name) {
                (Some(email), Some(name)) => format!("{} <{}>", name, email),
                (Some(email), None) => email.to_string(),
                (None, Some(name)) => name.to_string(),
                (None, None) => String::new(),
            })
            .unwrap_or_else(|| recipient.name().to_string());
        let logo_cid = format!("cid:{logo_cid}");
        let email = brand.email(recipient.locale().as_str()).await;
        let mut variables = Variables::new();
        email.insert_variables(&mut variables);
        variables.insert_single(CalendarTemplateVariable::PageTitle, subject.as_str());
        variables.insert_single(CalendarTemplateVariable::Lang, locale.name);
        variables.insert_single(CalendarTemplateVariable::Dir, locale.direction);
        variables.insert_single(
            CalendarTemplateVariable::Header,
            locale.calendar_alarm_header,
        );
        variables.insert_single(
            CalendarTemplateVariable::Footer,
            locale.calendar_alarm_footer,
        );
        variables.insert_single(
            CalendarTemplateVariable::ActionName,
            locale.calendar_alarm_open,
        );
        variables.insert_single(CalendarTemplateVariable::ActionUrl, webcal_uri.as_str());
        variables.insert_single(
            CalendarTemplateVariable::AttendeesTitle,
            locale.calendar_attendees,
        );
        if let Some(summary) = summary.filter(|summary| !summary.is_empty()) {
            variables.insert_single(CalendarTemplateVariable::EventTitle, summary);
        }
        variables.insert_single(CalendarTemplateVariable::LogoCid, logo_cid.as_str());
        if let Some(description) = description {
            variables.insert_single(CalendarTemplateVariable::EventDescription, description);
        }
        variables.insert_block(
            CalendarTemplateVariable::EventDetails,
            [
                Some(vec![
                    (CalendarTemplateVariable::Key, locale.calendar_start),
                    (CalendarTemplateVariable::Value, start.as_str()),
                ]),
                Some(vec![
                    (CalendarTemplateVariable::Key, locale.calendar_end),
                    (CalendarTemplateVariable::Value, end.as_str()),
                ]),
                location.map(|location| {
                    vec![
                        (CalendarTemplateVariable::Key, locale.calendar_location),
                        (CalendarTemplateVariable::Value, location),
                    ]
                }),
                conference.map(|conference| {
                    let mut detail = vec![
                        (CalendarTemplateVariable::Key, locale.calendar_conference),
                        (CalendarTemplateVariable::Value, conference),
                    ];
                    if let Some(link) = hyperlink(conference) {
                        detail.push((CalendarTemplateVariable::Link, link));
                    }
                    detail
                }),
                Some(vec![
                    (CalendarTemplateVariable::Key, locale.calendar_organizer),
                    (CalendarTemplateVariable::Value, organizer.as_str()),
                ]),
            ]
            .into_iter()
            .flatten(),
        );
        if !guests.is_empty() {
            variables.insert_block(
                CalendarTemplateVariable::Attendees,
                guests.into_iter().map(|(email, name)| {
                    [
                        (CalendarTemplateVariable::Key, name.unwrap_or_default()),
                        (CalendarTemplateVariable::Value, email.unwrap_or_default()),
                    ]
                }),
            );
        }
        let body = template.eval(&variables);
        drop(variables);
        Ok(Some(Details {
            to: rcpt_to,
            body,
            subject,
            logo: email.logo,
        }))
    }
}

fn alarm_sender_name<'x>(server: &'x Server, brand_name: Option<&'x str>) -> &'x str {
    let configured = server.core.groupware.alarms_from_name.as_str();
    if configured.is_empty() || configured == DEFAULT_ALARM_SENDER_NAME {
        brand_name.unwrap_or(configured)
    } else {
        configured
    }
}
