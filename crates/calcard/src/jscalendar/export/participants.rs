/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{IanaParse, export::OutputBudget},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarParameter,
        ICalendarParameterName, ICalendarParameterValue, ICalendarParticipationRole,
        ICalendarParticipationStatus, ICalendarProperty, ICalendarUserTypes, ICalendarValue, Uri,
    },
    jscalendar::{
        JSCalendarId, JSCalendarParticipationStatus, JSCalendarProgress, JSCalendarProperty,
        JSCalendarValue,
        export::{ConvertedComponent, ExportContext, values::ParameterText},
        ext::{JSCalendarKeyExt, JSCalendarObjectExt},
    },
};
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::borrow::Cow;

#[derive(Default)]
pub(super) struct OrganizerExport<'x> {
    pub(super) address: Option<Cow<'x, str>>,
    pub(super) sent_by: Option<Cow<'x, str>>,
    params: Vec<ICalendarParameter>,
    owner: Option<OrganizerOwner>,
    has_participant: bool,
    has_owners: bool,
}

enum OrganizerOwner {
    Attendee { entry: usize, position: usize },
    Organizer(String),
}

struct ParticipantExport<'x, I: JSCalendarId, B: JSCalendarId> {
    id: Key<'x, JSCalendarProperty<I>>,
    conversions: Option<ConvertedComponent<'x, I, B>>,
    attendee: ICalendarEntry,
    component: ICalendarComponent,
    has_address: bool,
    address: Option<Cow<'x, str>>,
    name: Option<Cow<'x, str>>,
    status: Option<JSCalendarParticipationStatus>,
    progress: Option<JSCalendarProgress>,
    description: Option<Cow<'x, str>>,
    description_content_type: Option<Cow<'x, str>>,
    is_uuid5_key: bool,
    references_key: bool,
    is_owner: bool,
}

impl ICalendar {
    pub(super) fn export_participants<'x, I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        parent: &mut ICalendarComponent,
        participants: Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        organizer: &mut OrganizerExport<'x>,
        options: &mut ExportContext<'_, B>,
    ) {
        organizer.has_owners = organizer.address.is_some()
            && participants.values().any(|participant| {
                participant
                    .as_object()
                    .is_some_and(ParticipantOwner::is_owner)
            });

        for (id, value) in participants.into_vec() {
            let Value::Object(mut members) = value else {
                continue;
            };
            let mut participant = ParticipantExport::new(id, &mut members);
            for (property, value) in members.into_vec() {
                participant.import_member(property, value, parent, options);
            }
            participant.write_to(self, parent, conversions, organizer, options);
        }
    }
}

impl<'x, I: JSCalendarId, B: JSCalendarId> ParticipantExport<'x, I, B> {
    fn new(
        id: Key<'x, JSCalendarProperty<I>>,
        members: &mut Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> Self {
        let conversions = ConvertedComponent::build(members);
        let mut attendee = ICalendarEntry::new(ICalendarProperty::Attendee);
        attendee.params.reserve_exact(members.len() + 1);
        ParticipantExport {
            id,
            conversions,
            attendee,
            component: ICalendarComponent::new(ICalendarComponentType::Participant),
            has_address: matches!(
                members.lookup(&Key::Property(JSCalendarProperty::CalendarAddress)),
                Some(Value::Str(_))
            ),
            address: None,
            name: None,
            status: None,
            progress: None,
            description: None,
            description_content_type: None,
            is_uuid5_key: false,
            references_key: false,
            is_owner: false,
        }
    }

    fn import_member(
        &mut self,
        property: Key<'x, JSCalendarProperty<I>>,
        value: Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        parent: &mut ICalendarComponent,
        options: &mut ExportContext<'_, B>,
    ) {
        let has_address = self.has_address;
        let params = &mut self.attendee.params;
        match (property, value) {
            (Key::Property(JSCalendarProperty::CalendarAddress), Value::Str(text)) => {
                self.is_uuid5_key = self.id.is_uuid5_of(text.as_bytes());
                self.address = Some(text);
            }
            (Key::Property(JSCalendarProperty::DelegatedFrom), Value::Object(obj))
                if has_address =>
            {
                params.extend(
                    obj.into_expanded_boolean_set().map(|key| {
                        ICalendarParameter::delegated_from(Uri::parse(key.into_string()))
                    }),
                );
            }
            (Key::Property(JSCalendarProperty::DelegatedFrom), Value::Str(text)) if has_address => {
                params.push(ICalendarParameter::delegated_from(Uri::parse(
                    text.into_owned(),
                )));
            }
            (Key::Property(JSCalendarProperty::DelegatedTo), Value::Object(obj)) if has_address => {
                params
                    .extend(obj.into_expanded_boolean_set().map(|key| {
                        ICalendarParameter::delegated_to(Uri::parse(key.into_string()))
                    }));
            }
            (Key::Property(JSCalendarProperty::DelegatedTo), Value::Str(text)) if has_address => {
                params.push(ICalendarParameter::delegated_to(Uri::parse(
                    text.into_owned(),
                )));
            }
            (Key::Property(JSCalendarProperty::Email), Value::Str(text)) if has_address => {
                params.push(ICalendarParameter::email(text.into_owned()));
            }
            (Key::Property(JSCalendarProperty::ExpectReply), Value::Bool(value)) if has_address => {
                params.push(ICalendarParameter::rsvp(value));
            }
            (
                Key::Property(JSCalendarProperty::Kind),
                Value::Element(JSCalendarValue::ParticipantKind(kind)),
            ) if has_address => {
                params.push(ICalendarParameter::cutype(ICalendarUserTypes::from(kind)));
            }
            (Key::Property(JSCalendarProperty::Kind), Value::Str(text))
                if has_address
                    && text.is_param_token()
                    && ICalendarUserTypes::parse(text.as_bytes()).is_none() =>
            {
                params.push(ICalendarParameter::cutype(text.into_owned()));
            }
            (Key::Property(JSCalendarProperty::MemberOf), Value::Object(obj)) if has_address => {
                params.extend(
                    obj.into_expanded_boolean_set()
                        .map(|key| ICalendarParameter::member(Uri::parse(key.into_string()))),
                );
            }
            (Key::Property(JSCalendarProperty::Name), Value::Str(text)) => {
                if has_address {
                    params.push(ICalendarParameter::cn(ICalendarParameterValue::Null));
                }
                self.name = Some(text);
            }
            (
                Key::Property(JSCalendarProperty::ParticipationStatus),
                Value::Element(JSCalendarValue::ParticipationStatus(status)),
            ) if has_address => {
                if self.status.is_none() && self.progress.is_none() {
                    params.push(ICalendarParameter::partstat(ICalendarParameterValue::Null));
                }
                self.status = Some(status);
            }
            (
                Key::Property(JSCalendarProperty::Progress),
                Value::Element(JSCalendarValue::Progress(progress)),
            ) if has_address => {
                if self.status.is_none() && self.progress.is_none() {
                    params.push(ICalendarParameter::partstat(ICalendarParameterValue::Null));
                }
                self.progress = Some(progress);
            }
            (
                Key::Property(JSCalendarProperty::Role),
                Value::Element(JSCalendarValue::ParticipantRole(role)),
            ) if has_address => {
                params.push(ICalendarParameter::role(ICalendarParticipationRole::from(
                    role,
                )));
            }
            (Key::Property(JSCalendarProperty::Role), Value::Str(text))
                if has_address
                    && text.is_param_token()
                    && ICalendarParticipationRole::parse(text.as_bytes()).is_none() =>
            {
                params.push(ICalendarParameter::role(text.into_owned()));
            }
            (Key::Property(JSCalendarProperty::IsOwner), Value::Bool(value)) if has_address => {
                self.is_owner = value;
                params.push(ICalendarParameter::owner(value));
            }
            (Key::Property(JSCalendarProperty::SentBy), Value::Str(text)) if has_address => {
                params.push(ICalendarParameter::sent_by(Uri::from_mail_address(
                    text.into_owned(),
                )));
            }
            (Key::Property(JSCalendarProperty::Description), Value::Str(text)) => {
                self.description = Some(text);
            }
            (Key::Property(JSCalendarProperty::DescriptionContentType), Value::Str(text)) => {
                self.description_content_type = Some(text);
            }
            (Key::Property(JSCalendarProperty::Links), Value::Object(obj)) => {
                self.component
                    .import_links(obj, &mut self.conversions, options);
            }
            (Key::Property(JSCalendarProperty::PercentComplete), Value::Number(number)) => {
                match number
                    .as_i64()
                    .filter(|percent| (0..=100).contains(percent))
                {
                    Some(percent) => {
                        self.component.entries.push(
                            ICalendarEntry::new(ICalendarProperty::PercentComplete)
                                .with_value(percent)
                                .import_converted(
                                    &[JSCalendarProperty::PercentComplete],
                                    &mut self.conversions,
                                    &mut options.output,
                                ),
                        );
                    }
                    None => {
                        self.component.insert_jsprop::<I, B>(
                            &mut options.output,
                            &[JSCalendarProperty::PercentComplete::<I>
                                .to_string()
                                .as_ref()],
                            Value::Number(number),
                        );
                    }
                }
            }
            (Key::Property(JSCalendarProperty::Type | JSCalendarProperty::ICalendar), _) => {}
            (property, value) => {
                if self.conversions.is_none() && has_address {
                    self.references_key |= parent.insert_jsprop(
                        &mut options.output,
                        &[
                            JSCalendarProperty::Participants::<I>.to_string().as_ref(),
                            self.id.to_string().as_ref(),
                            property.to_string().as_ref(),
                        ],
                        value,
                    );
                } else {
                    self.component.insert_jsprop(
                        &mut options.output,
                        &[property.to_string().as_ref()],
                        value,
                    );
                }
            }
        }
    }

    fn partstat(&self) -> Option<ICalendarParticipationStatus> {
        match (self.status, self.progress) {
            (Some(JSCalendarParticipationStatus::Accepted) | None, Some(progress)) => {
                progress.to_partstat()
            }
            (status, _) => status.map(Into::into),
        }
    }

    fn write_to(
        mut self,
        ical: &mut ICalendar,
        parent: &mut ICalendarComponent,
        root_conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        organizer: &mut OrganizerExport<'x>,
        options: &mut ExportContext<'_, B>,
    ) {
        if let Some(description) = self.description.take() {
            self.component.add_description(
                description,
                self.description_content_type.take(),
                &mut self.conversions,
                &mut options.output,
            );
        } else if let Some(content_type) = self.description_content_type.take() {
            self.component.insert_jsprop::<I, B>(
                &mut options.output,
                &[JSCalendarProperty::DescriptionContentType::<I>
                    .to_string()
                    .as_ref()],
                Value::Str(content_type),
            );
        }

        let is_organizer = self.has_address
            && organizer.address.is_some()
            && organizer.address == self.address
            && !organizer.has_participant
            && (self.is_owner || !organizer.has_owners);
        organizer.has_participant |= is_organizer;

        let mut partstat = self.partstat();
        let has_component =
            !self.has_address || !self.component.entries.is_empty() || self.conversions.is_some();
        let has_attendee = self.has_address
            && (partstat.is_some()
                || self
                    .conversions
                    .as_ref()
                    .is_none_or(|conversions| !conversions.has_component_address())
                || self.attendee.params.iter().any(|param| {
                    !matches!(param.value, ICalendarParameterValue::Null)
                        && !(is_organizer && param.is_stated_by_organizer())
                }));

        let name = self
            .name
            .as_deref()
            .filter(|_| has_attendee || is_organizer);
        self.attendee
            .params
            .retain_mut(|param| match (&param.name, &param.value) {
                (ICalendarParameterName::Partstat, ICalendarParameterValue::Null) => {
                    partstat.take().is_some_and(|partstat| {
                        param.value = ICalendarParameterValue::Partstat(partstat);
                        true
                    })
                }
                (ICalendarParameterName::Cn, ICalendarParameterValue::Null) => {
                    name.is_some_and(|name| {
                        param.value = ICalendarParameterValue::Text(name.to_string());
                        true
                    })
                }
                _ => true,
            });

        let stripped_owner = is_organizer
            .then(|| {
                self.attendee
                    .params
                    .iter()
                    .position(|param| param.name == ICalendarParameterName::Owner)
            })
            .flatten()
            .inspect(|&position| {
                self.attendee.params.remove(position);
            });

        if let Some(address) = self.address {
            let address = ICalendarValue::Uri(Uri::parse(address.into_owned()));

            if has_component {
                self.component.entries.push(
                    ICalendarEntry::new(ICalendarProperty::CalendarAddress)
                        .with_value(address.clone()),
                );
            }
            if has_attendee {
                self.attendee.values.push(address);
            }
        }

        if let Some(name) = self.name
            && has_component
            && !has_attendee
        {
            self.component.entries.push(
                ICalendarEntry::new(ICalendarProperty::Summary)
                    .with_value(name.into_owned())
                    .import_converted(
                        &[JSCalendarProperty::Name],
                        &mut self.conversions,
                        &mut options.output,
                    ),
            );
        }

        let mut is_organizer_only = is_organizer
            && !has_component
            && self
                .attendee
                .params
                .iter()
                .all(|param| param.is_shared_with_organizer());

        let participant_id = self.id.into_string();

        if is_organizer_only {
            let mut converted = ICalendarEntry::new(ICalendarProperty::Organizer)
                .import_converted_with_id(
                    &[JSCalendarProperty::Participants],
                    root_conversions,
                    Some(participant_id.as_str()),
                    &mut options.output,
                );
            is_organizer_only = converted.name != ICalendarProperty::Attendee;
            converted.params.retain(|param| {
                !param.name.yields_to_participant() || !self.attendee.has_parameter(&param.name)
            });
            self.attendee.params.append(&mut converted.params);
        }

        let needs_jsid = !self.is_uuid5_key || self.references_key;
        if is_organizer_only {
            organizer.params.append(&mut self.attendee.params);
            if needs_jsid {
                organizer
                    .params
                    .push(ICalendarParameter::jsid(participant_id.clone()));
            }
            organizer.owner = Some(OrganizerOwner::Organizer(participant_id.clone()));
        } else if is_organizer {
            organizer.params.extend(
                self.attendee
                    .params
                    .iter()
                    .filter(|param| param.is_shared_with_organizer())
                    .cloned(),
            );
            if self.is_owner {
                organizer.owner = Some(OrganizerOwner::Organizer(participant_id.clone()));
            }
        }

        if has_component {
            if needs_jsid {
                self.component.entries.push(
                    ICalendarEntry::new(ICalendarProperty::Jsid).with_value(participant_id.clone()),
                );
            }
            let component = match self.conversions {
                Some(conversions) => {
                    conversions.apply_conversions(self.component, ical, &mut options.output)
                }
                None => self.component,
            };
            parent.component_ids.push(ical.push_component(component));
        }

        if !self.attendee.values.is_empty() && !is_organizer_only {
            let mut attendee = self.attendee.import_converted_with_id(
                &[JSCalendarProperty::Participants],
                root_conversions,
                Some(participant_id.as_str()),
                &mut options.output,
            );
            if needs_jsid {
                attendee.add_param(ICalendarParameter::jsid(participant_id));
            }
            if let Some(position) = stripped_owner.filter(|_| self.is_owner) {
                organizer.owner = Some(OrganizerOwner::Attendee {
                    entry: parent.entries.len(),
                    position,
                });
            }

            parent.entries.push(attendee);
        }
    }
}

trait ParticipantOwner {
    fn is_owner(&self) -> bool;
}

impl<I: JSCalendarId, B: JSCalendarId> ParticipantOwner
    for Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn is_owner(&self) -> bool {
        matches!(
            self.lookup(&Key::Property(JSCalendarProperty::IsOwner)),
            Some(Value::Bool(true))
        ) && matches!(
            self.lookup(&Key::Property(JSCalendarProperty::CalendarAddress)),
            Some(Value::Str(_))
        )
    }
}

impl OrganizerExport<'_> {
    pub(super) fn write_to<I: JSCalendarId, B: JSCalendarId>(
        self,
        parent: &mut ICalendarComponent,
        root_conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        let Some(address) = self.address else {
            return;
        };
        let mut params = self.params;
        let mut organizer = ICalendarEntry::new(ICalendarProperty::Organizer).import_converted(
            &[JSCalendarProperty::OrganizerCalendarAddress],
            root_conversions,
            output,
        );
        if let Some(sent_by) = self.sent_by
            && !params
                .iter()
                .any(|param| param.name == ICalendarParameterName::SentBy)
        {
            params.push(ICalendarParameter::sent_by(Uri::from_mail_address(
                sent_by.into_owned(),
            )));
        }
        organizer.params.retain(|preserved| {
            !preserved.name.yields_to_participant()
                || !params.iter().any(|param| param.name == preserved.name)
        });
        organizer.params.append(&mut params);
        organizer.values = SmallVec::from([ICalendarValue::Uri(Uri::parse(address.into_owned()))]);

        if !organizer.organizer_is_participant(parent.has_stated_owner()) {
            match self.owner {
                Some(OrganizerOwner::Attendee { entry, position }) => {
                    if let Some(attendee) = parent.entries.get_mut(entry) {
                        attendee.params.insert(
                            position.min(attendee.params.len()),
                            ICalendarParameter::owner(true),
                        );
                    }
                }
                Some(OrganizerOwner::Organizer(participant_id)) => {
                    organizer
                        .params
                        .push(ICalendarParameter::jsid(participant_id));
                }
                None => {}
            }
        }

        organizer.name = ICalendarProperty::Organizer;
        parent.entries.push(organizer);
    }
}

impl ICalendarParameterName {
    pub(super) fn yields_to_participant(&self) -> bool {
        matches!(
            self,
            ICalendarParameterName::Cutype
                | ICalendarParameterName::Email
                | ICalendarParameterName::Owner
                | ICalendarParameterName::Role
                | ICalendarParameterName::SentBy
        )
    }
}

impl ICalendarParameter {
    fn is_stated_by_organizer(&self) -> bool {
        self.name == ICalendarParameterName::Owner || self.is_shared_with_organizer()
    }

    fn is_shared_with_organizer(&self) -> bool {
        matches!(
            self.name,
            ICalendarParameterName::Cn
                | ICalendarParameterName::Email
                | ICalendarParameterName::SentBy
        )
    }
}
