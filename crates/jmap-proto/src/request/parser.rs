/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Call, Request, RequestMethod,
    method::{MethodFunction, MethodName, MethodObject},
};
use crate::request::{
    CopyRequestMethod, GetRequestMethod, ParseRequestMethod, QueryChangesRequestMethod,
    QueryRequestMethod, SetRequestMethod, capability::RequestedCapabilities,
    deserialize::DeserializeArguments,
};
use compact_str::{CompactString, ToCompactString};
use registry::schema::prelude::ObjectType;
use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::value::RawValue;
use simdutf8::basic::from_utf8;
use std::{
    borrow::Cow,
    fmt::{self, Display, Write},
    marker::PhantomData,
};
use utils::text::{CowStr, utf8_lossy};

const MAX_ERROR_EXCERPT: usize = 1024;

#[derive(Default)]
pub(crate) struct ErrorText(CompactString);

impl ErrorText {
    #[cold]
    #[inline(never)]
    pub(crate) fn capped(err: impl Display) -> CompactString {
        let mut text = ErrorText::default();
        let _ = write!(text, "{err}");
        text.0.shrink_to_fit();
        text.0
    }
}

impl fmt::Write for ErrorText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let room = MAX_ERROR_EXCERPT.saturating_sub(self.0.len());
        let excerpt = text
            .get(..text.floor_char_boundary(room))
            .unwrap_or_default();
        self.0.push_str(excerpt);
        if excerpt.len() == text.len() {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

pub(crate) fn json_error_event(text: &str) -> trc::JmapEvent {
    if serde_json::from_str::<IgnoredAny>(text).is_ok() {
        trc::JmapEvent::NotRequest
    } else {
        trc::JmapEvent::NotJson
    }
}

impl<'x> Request<'x> {
    pub fn parse(json: &'x [u8], max_calls: usize, max_size: usize) -> trc::Result<Self> {
        if json.len() <= max_size {
            let request = match from_utf8(json) {
                Ok(text) => serde_json::from_str::<Request>(text)
                    .or_else(|err| Self::parse_lenient(text, err)),
                Err(err) => Err((trc::JmapEvent::NotJson, err.to_compact_string())),
            };
            match request {
                Ok(mut request) => {
                    if let Some(capability) = request.unknown_capability.take() {
                        Err(trc::JmapEvent::UnknownCapability
                            .into_err()
                            .details(capability))
                    } else if request.method_calls.len() <= max_calls {
                        Ok(request)
                    } else {
                        Err(trc::LimitEvent::CallsIn.into_err())
                    }
                }
                Err((event, err)) => {
                    Err(event
                        .into_err()
                        .reason(err)
                        .details(CompactString::from(utf8_lossy(
                            json.get(..MAX_ERROR_EXCERPT).unwrap_or(json),
                        ))))
                }
            }
        } else {
            Err(trc::LimitEvent::SizeRequest.into_err())
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_lenient(
        text: &'x str,
        err: serde_json::Error,
    ) -> Result<Self, (trc::JmapEvent, CompactString)> {
        let reason = ErrorText::capped(err);
        serde_json::from_str::<LenientRequest>(text)
            .map(|request| request.0)
            .map_err(|_| (json_error_event(text), reason))
    }

    pub(crate) fn deserialize_field<A, C>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: MapAccess<'x>,
        C: CallList<'x>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"using" => {
                let requested = map.next_value::<RequestedCapabilities>()?;
                self.using = requested.ids;
                self.unknown_capability = requested.unknown;
            },
            b"methodCalls" => {
                self.method_calls = map.next_value::<C>()?.into_calls();
            },
            b"createdIds" => {
                self.created_ids = map.next_value()?;
            },
            _ => {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        );

        Ok(())
    }
}

pub(crate) trait CallList<'de>: Deserialize<'de> {
    fn into_calls(self) -> Vec<Call<RequestMethod<'de>>>;
}

impl<'de> CallList<'de> for Vec<Call<RequestMethod<'de>>> {
    fn into_calls(self) -> Vec<Call<RequestMethod<'de>>> {
        self
    }
}

impl<'de> CallList<'de> for Vec<LenientCall<'de>> {
    fn into_calls(self) -> Vec<Call<RequestMethod<'de>>> {
        self.into_iter().map(|call| call.0).collect()
    }
}

impl<'de> DeserializeArguments<'de> for Request<'de> {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: MapAccess<'de>,
    {
        self.deserialize_field::<A, Vec<Call<RequestMethod<'de>>>>(key, map)
    }
}

pub(crate) struct LenientRequest<'x>(pub Request<'x>);

#[repr(transparent)]
pub(crate) struct LenientCall<'x>(Call<RequestMethod<'x>>);

struct MethodArguments(MethodName);

impl<'de> DeserializeSeed<'de> for MethodArguments {
    type Value = RequestMethod<'de>;

    #[inline(always)]
    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        let name = self.0;
        Ok(match (name.fnc, name.obj) {
            (MethodFunction::Get, MethodObject::SearchSnippet) => {
                RequestMethod::SearchSnippet(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::GetAvailability, MethodObject::Principal) => RequestMethod::Get(
                GetRequestMethod::PrincipalAvailability(Deserialize::deserialize(deserializer)?),
            ),
            (MethodFunction::Get, _) => {
                GetRequestMethod::deserialize_arguments(name, deserializer)?
            }
            (MethodFunction::Set, _) => {
                SetRequestMethod::deserialize_arguments(name, deserializer)?
            }
            (MethodFunction::Changes, _) => {
                RequestMethod::Changes(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::Query, _) => {
                QueryRequestMethod::deserialize_arguments(name, deserializer)?
            }
            (MethodFunction::QueryChanges, _) => {
                QueryChangesRequestMethod::deserialize_arguments(name, deserializer)?
            }
            (MethodFunction::Copy, _) => {
                CopyRequestMethod::deserialize_arguments(name, deserializer)?
            }
            (MethodFunction::Parse, MethodObject::Mdn) => {
                RequestMethod::MdnParse(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::Parse, _) => {
                ParseRequestMethod::deserialize_arguments(name, deserializer)?
            }
            (MethodFunction::Send, MethodObject::Mdn) => {
                RequestMethod::MdnSend(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::Import, MethodObject::Email) => {
                RequestMethod::ImportEmail(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::Lookup, MethodObject::Blob) => {
                RequestMethod::LookupBlob(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::Upload, MethodObject::Blob) => {
                RequestMethod::UploadBlob(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::Validate, MethodObject::SieveScript) => {
                RequestMethod::ValidateScript(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::RegistrationOptions, MethodObject::Registry(ObjectType::Passkey)) => {
                RequestMethod::PasskeyRegistrationOptions(Deserialize::deserialize(deserializer)?)
            }
            (MethodFunction::Echo, MethodObject::Core) => {
                RequestMethod::Echo(Deserialize::deserialize(deserializer)?)
            }
            _ => RequestMethod::not_offered(name, deserializer)?,
        })
    }
}

struct CallVisitor;

impl<'de> Visitor<'de> for CallVisitor {
    type Value = Call<RequestMethod<'de>>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an array with 3 elements")
    }

    fn visit_seq<V>(self, mut seq: V) -> Result<Call<RequestMethod<'de>>, V::Error>
    where
        V: SeqAccess<'de>,
    {
        let method_name = seq
            .next_element::<CowStr>()?
            .map(|name| name.0)
            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let (name, method) = match MethodName::parse(method_name.as_ref()) {
            Some(name) => match seq.next_element_seed(MethodArguments(name)) {
                Ok(Some(method)) => (name, method),
                Err(err) => (name, RequestMethod::invalid(err)),
                Ok(None) => {
                    return Err(de::Error::invalid_length(1, &self));
                }
            },
            None => {
                seq.next_element::<IgnoredAny>()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                (MethodName::error(), RequestMethod::unknown(method_name))
            }
        };

        let id = seq
            .next_element::<String>()?
            .ok_or_else(|| de::Error::invalid_length(2, &self))?;

        Ok(Call { id, method, name })
    }
}

struct LenientCallVisitor;

impl<'de> Visitor<'de> for LenientCallVisitor {
    type Value = LenientCall<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an array with 3 elements")
    }

    fn visit_seq<V>(self, mut seq: V) -> Result<LenientCall<'de>, V::Error>
    where
        V: SeqAccess<'de>,
    {
        let method_name = seq
            .next_element::<CowStr>()?
            .map(|name| name.0)
            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let arguments = seq
            .next_element::<&'de RawValue>()?
            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
        let id = seq
            .next_element::<String>()?
            .ok_or_else(|| de::Error::invalid_length(2, &self))?;
        let (name, method) = match MethodName::parse(method_name.as_ref()) {
            Some(name) => {
                let mut deserializer = serde_json::Deserializer::from_str(arguments.get());
                match MethodArguments(name).deserialize(&mut deserializer) {
                    Ok(method) => (name, method),
                    Err(err) => (name, RequestMethod::invalid(err)),
                }
            }
            None => (MethodName::error(), RequestMethod::unknown(method_name)),
        };

        Ok(LenientCall(Call { id, method, name }))
    }
}

impl<'de> Deserialize<'de> for LenientCall<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(LenientCallVisitor)
    }
}

impl RequestMethod<'_> {
    fn invalid(err: impl Display) -> Self {
        RequestMethod::Error(
            trc::JmapEvent::InvalidArguments
                .into_err()
                .details(ErrorText::capped(err)),
        )
    }

    pub(super) fn not_offered<'de, D>(name: MethodName, deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        IgnoredAny::deserialize(deserializer)?;
        Ok(RequestMethod::unknown(name.as_str()))
    }

    fn unknown(method_name: Cow<'_, str>) -> Self {
        RequestMethod::Error(
            trc::JmapEvent::UnknownMethod
                .into_err()
                .details(method_name.into_owned()),
        )
    }
}

struct RequestVisitor<C> {
    _calls: PhantomData<C>,
}

impl<'de, C: CallList<'de>> Visitor<'de> for RequestVisitor<C> {
    type Value = Request<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JMAP request object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut target = Request::default();
        let mut has_using = false;
        let mut has_method_calls = false;

        while let Some(CowStr(key)) = map.next_key()? {
            match key.as_ref() {
                "using" => has_using = true,
                "methodCalls" => has_method_calls = true,
                _ => {}
            }
            target.deserialize_field::<A, C>(&key, &mut map)?;
        }

        if !has_using || !has_method_calls {
            return Err(de::Error::custom(
                "Request is missing the \"using\" or \"methodCalls\" property.",
            ));
        }

        Ok(target)
    }
}

impl<'de> Deserialize<'de> for Request<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(RequestVisitor::<Vec<Call<RequestMethod<'de>>>> {
            _calls: PhantomData,
        })
    }
}

impl<'de> Deserialize<'de> for LenientRequest<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer
            .deserialize_map(RequestVisitor::<Vec<LenientCall<'de>>> {
                _calls: PhantomData,
            })
            .map(LenientRequest)
    }
}

impl<'de> Deserialize<'de> for Call<RequestMethod<'de>> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(CallVisitor)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/request/parser/tests.rs"]
mod tests;
