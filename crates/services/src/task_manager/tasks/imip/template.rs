/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use calcard::icalendar::{ICalendarMethod, ICalendarParticipationStatus, ICalendarProperty};
use common::{
    Server, brand::email::EmailBrand, config::groupware::CalendarTemplateVariable, i18n::Locale,
};
use groupware::scheduling::{
    ItipField, ItipSummary, ItipValue,
    format::{DateStyle, TextFormatter, hyperlink},
    rsvp::ItipRsvpUrl,
};
use mail_parser::decoders::html::html_to_text;
use store::ahash::AHashMap;
use utils::template::{Template, Variable, Variables};

const DETAIL_PROPERTIES: [ICalendarProperty; 7] = [
    ICalendarProperty::Summary,
    ICalendarProperty::Description,
    ICalendarProperty::Dtstart,
    ICalendarProperty::Rrule,
    ICalendarProperty::Location,
    ICalendarProperty::Conference,
    ICalendarProperty::Comment,
];

type TemplateVariables = Variables<CalendarTemplateVariable, String>;

pub struct RenderedBody {
    pub html: String,
    pub text: String,
}

pub struct ItipTemplate<'x> {
    template: &'x Template<CalendarTemplateVariable>,
    locale: &'static Locale,
    variables: TemplateVariables,
    accepts_reply: bool,
    is_recurring: bool,
    rsvp_links: Vec<(&'static str, String)>,
    pub subject: String,
}

struct Heading {
    title: &'static str,
    banner: Option<Banner>,
}

struct Banner {
    color: &'static str,
    text: String,
}

struct EventDetails<'x> {
    formatter: &'x TextFormatter,
    variables: TemplateVariables,
    subject: String,
    rows: Vec<AHashMap<CalendarTemplateVariable, String>>,
    when: Option<(usize, &'x ItipValue)>,
}

impl<'x> ItipTemplate<'x> {
    pub fn new(
        server: &'x Server,
        formatter: &TextFormatter,
        from: &str,
        summary: &ItipSummary,
        logo_cid: &str,
        brand: &EmailBrand<'_>,
    ) -> Self {
        let locale = formatter.locale;
        let mut variables = Variables::new();
        brand.insert_variables(&mut variables);

        let heading = Heading::new(summary, from, locale);
        if let Some(Banner { color, text }) = heading.banner {
            variables.insert_single(CalendarTemplateVariable::Header, text);
            variables.insert_single(CalendarTemplateVariable::Color, color.to_string());
        }

        let fields = summary.fields();
        let mut details = EventDetails {
            formatter,
            variables,
            subject: format!("{}: ", heading.title),
            rows: Vec::with_capacity(4),
            when: None,
        };
        for property in &DETAIL_PROPERTIES {
            let mut previous = summary
                .previous_fields()
                .iter()
                .filter(|field| &field.name == property);
            for field in fields.iter().filter(|field| &field.name == property) {
                details.add(field, previous.next().map(|field| &field.value));
            }
        }
        let (subject, mut variables) = details.finish();

        variables.insert_single(CalendarTemplateVariable::PageTitle, subject.clone());
        variables.insert_single(CalendarTemplateVariable::Lang, locale.name.to_string());
        variables.insert_single(CalendarTemplateVariable::Dir, locale.direction.to_string());
        variables.insert_single(CalendarTemplateVariable::LogoCid, format!("cid:{logo_cid}"));
        variables.insert_block(
            CalendarTemplateVariable::Footer,
            [locale.calendar_imip_footer_1, locale.calendar_imip_footer_2]
                .map(|line| [(CalendarTemplateVariable::Key, line.to_string())]),
        );

        let mut template = ItipTemplate {
            template: &server.core.groupware.itip_template,
            locale,
            variables,
            accepts_reply: summary.accepts_reply(),
            is_recurring: fields
                .iter()
                .any(|field| field.name == ICalendarProperty::Rrule),
            rsvp_links: Vec::new(),
            subject,
        };
        template.add_participants(fields);
        template
    }

    fn add_participants(&mut self, fields: &[ItipField]) {
        let Some(ItipValue::Participants(participants)) = fields
            .iter()
            .find(|field| field.name == ICalendarProperty::Attendee)
            .map(|field| &field.value)
        else {
            return;
        };
        let locale = self.locale;
        self.variables.insert_single(
            CalendarTemplateVariable::AttendeesTitle,
            locale.calendar_attendees.to_string(),
        );
        self.variables.insert_block(
            CalendarTemplateVariable::Attendees,
            participants.iter().map(|participant| {
                let name = match (&participant.name, participant.is_organizer) {
                    (Some(name), true) => format!("{name} - {}", locale.calendar_organizer),
                    (None, true) => locale.calendar_organizer.to_string(),
                    (Some(name), false) => name.to_string(),
                    (None, false) => String::new(),
                };
                [
                    (CalendarTemplateVariable::Key, name),
                    (
                        CalendarTemplateVariable::Value,
                        participant.email.to_string(),
                    ),
                ]
            }),
        );
    }

    pub fn accepts_reply(&self) -> bool {
        self.accepts_reply
    }

    pub fn set_recipient(&mut self, to: &str, rsvp_url: Option<&ItipRsvpUrl>) -> bool {
        let locale = self.locale;
        let variables = &mut self.variables;
        variables.items.remove(&CalendarTemplateVariable::Rsvp);
        variables.items.remove(&CalendarTemplateVariable::Actions);
        self.rsvp_links.clear();

        let Some(rsvp_url) = rsvp_url else {
            return false;
        };
        let reply_as = if self.is_recurring {
            locale.calendar_reply_as
        } else {
            locale.calendar_reply_as_event
        };
        variables.insert_single(
            CalendarTemplateVariable::Rsvp,
            reply_as.replace("$name", to),
        );
        self.rsvp_links.extend(
            [
                (ICalendarParticipationStatus::Accepted, locale.calendar_yes),
                (ICalendarParticipationStatus::Declined, locale.calendar_no),
                (
                    ICalendarParticipationStatus::Tentative,
                    locale.calendar_maybe,
                ),
            ]
            .into_iter()
            .map(|(status, title)| (title, rsvp_url.url(&status))),
        );
        variables.insert_block(
            CalendarTemplateVariable::Actions,
            self.rsvp_links
                .iter()
                .zip(["info", "danger", "warning"])
                .map(|((title, url), color)| {
                    [
                        (CalendarTemplateVariable::ActionName, title.to_string()),
                        (CalendarTemplateVariable::ActionUrl, url.clone()),
                        (CalendarTemplateVariable::Color, color.to_string()),
                    ]
                }),
        );
        true
    }

    pub fn render(&self) -> RenderedBody {
        let html = self.template.eval(&self.variables);
        let mut text = html_to_text(&html);
        for (title, url) in &self.rsvp_links {
            text.push('\n');
            text.push_str(title);
            text.push_str(": ");
            text.push_str(url);
        }
        RenderedBody { text, html }
    }
}

impl Heading {
    fn new(summary: &ItipSummary, from: &str, locale: &'static Locale) -> Self {
        let by_sender = |text: &str| text.replace("$name", from);
        let (title, color, text) = match summary {
            ItipSummary::Invite(_) => {
                return Heading {
                    title: locale.calendar_invitation,
                    banner: None,
                };
            }
            ItipSummary::Update {
                method: ICalendarMethod::Counter,
                ..
            } => (
                locale.calendar_new_time_proposed,
                "warning",
                by_sender(locale.calendar_participant_proposed),
            ),
            ItipSummary::Update { .. } => (
                locale.calendar_updated_invitation,
                "info",
                locale.calendar_event_updated.to_string(),
            ),
            ItipSummary::Cancel(_) => (
                locale.calendar_cancelled,
                "danger",
                locale.calendar_event_cancelled.to_string(),
            ),
            ItipSummary::Rsvp { part_stat, .. } => {
                let (title, color, text) = match part_stat {
                    ICalendarParticipationStatus::Accepted => (
                        locale.calendar_accepted,
                        "info",
                        locale.calendar_participant_accepted,
                    ),
                    ICalendarParticipationStatus::Declined => (
                        locale.calendar_declined,
                        "danger",
                        locale.calendar_participant_declined,
                    ),
                    ICalendarParticipationStatus::Tentative => (
                        locale.calendar_tentative,
                        "warning",
                        locale.calendar_participant_tentative,
                    ),
                    ICalendarParticipationStatus::Delegated => (
                        locale.calendar_delegated,
                        "warning",
                        locale.calendar_participant_delegated,
                    ),
                    _ => (
                        locale.calendar_reply,
                        "info",
                        locale.calendar_participant_reply,
                    ),
                };
                (title, color, by_sender(text))
            }
        };

        Heading {
            title,
            banner: Some(Banner { color, text }),
        }
    }
}

impl<'x> EventDetails<'x> {
    fn add(&mut self, field: &'x ItipField, previous: Option<&ItipValue>) {
        let formatter = self.formatter;
        let locale = formatter.locale;
        let label = match &field.name {
            ICalendarProperty::Summary => locale.calendar_summary,
            ICalendarProperty::Description => locale.calendar_description,
            ICalendarProperty::Dtstart | ICalendarProperty::Rrule => locale.calendar_when,
            ICalendarProperty::Location => locale.calendar_location,
            ICalendarProperty::Conference => locale.calendar_conference,
            ICalendarProperty::Comment => locale.calendar_comment,
            _ => return,
        };
        let value = formatter.field_to_string(&field.value, DateStyle::Long);

        let variable = match &field.name {
            ICalendarProperty::Summary => {
                self.subject.push_str(&value);
                Some(CalendarTemplateVariable::EventTitle)
            }
            ICalendarProperty::Description => Some(CalendarTemplateVariable::EventDescription),
            ICalendarProperty::Dtstart | ICalendarProperty::Rrule if self.when.is_none() => {
                self.subject.push_str(" @ ");
                self.subject.push_str(&value);
                None
            }
            _ => None,
        };
        if let Some(variable) = variable {
            if previous.is_none() {
                self.variables.insert_single(variable, value);
                return;
            }
            self.variables.insert_single(variable, value.clone());
        }

        if matches!(field.name, ICalendarProperty::Rrule)
            && let Some((index, start)) = self.when
            && let Some(row) = self.rows.get_mut(index)
        {
            if let Some(when) = row.get_mut(&CalendarTemplateVariable::Value) {
                when.push_str(", ");
                when.push_str(&value);
            }
            if let Some(previous) = previous {
                row.insert(
                    CalendarTemplateVariable::Changed,
                    locale.calendar_changed.to_string(),
                );
                let old_value = row
                    .entry(CalendarTemplateVariable::OldValue)
                    .or_insert_with(|| formatter.field_to_string(start, DateStyle::Short));
                old_value.push_str(", ");
                formatter.field(old_value, previous, DateStyle::Short);
            }
            return;
        }

        let mut row = AHashMap::with_capacity(4);
        row.insert(CalendarTemplateVariable::Key, label.to_string());
        if matches!(field.name, ICalendarProperty::Conference)
            && let Some(link) = hyperlink(&value)
        {
            row.insert(CalendarTemplateVariable::Link, link.to_string());
        }
        row.insert(CalendarTemplateVariable::Value, value);
        if let Some(previous) = previous {
            row.insert(
                CalendarTemplateVariable::Changed,
                locale.calendar_changed.to_string(),
            );
            row.insert(
                CalendarTemplateVariable::OldValue,
                formatter.field_to_string(previous, DateStyle::Short),
            );
        }
        if matches!(field.name, ICalendarProperty::Dtstart) && self.when.is_none() {
            self.when = Some((self.rows.len(), &field.value));
        }
        self.rows.push(row);
    }

    fn finish(mut self) -> (String, TemplateVariables) {
        if !self.rows.is_empty() {
            self.variables.items.insert(
                CalendarTemplateVariable::EventDetails,
                Variable::Block(self.rows),
            );
        }
        (self.subject, self.variables)
    }
}
