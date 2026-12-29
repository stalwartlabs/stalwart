/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    error::set::SetError, method::set::SetResponse, object::JmapObject, request::MaybeInvalid,
};
use jmap_tools::{Property, Value};
use types::id::Id;

#[derive(Debug)]
pub enum SetFailure<P: Property> {
    Rejected(SetError<P>),
    Internal(trc::Error),
}

pub trait RecordOutcome<T: JmapObject> {
    fn accept_update(&mut self, id: MaybeInvalid<Id>, will_destroy: &[Id]) -> Option<Id>;

    fn record_create<V>(
        &mut self,
        id: String,
        result: Result<V, SetFailure<T::Property>>,
    ) -> trc::Result<Option<(String, V)>>;

    #[allow(clippy::type_complexity)]
    fn record_update(
        &mut self,
        id: Id,
        result: Result<Option<Value<'static, T::Property, T::Element>>, SetFailure<T::Property>>,
    ) -> trc::Result<()>;

    fn record_destroy(
        &mut self,
        id: Id,
        result: Result<(), SetFailure<T::Property>>,
    ) -> trc::Result<()>;
}

pub trait PartialFailure: Sized {
    fn or_partial_failure(self, has_changes: bool, session_id: u64) -> Self;
}

impl PartialFailure for trc::Result<()> {
    fn or_partial_failure(self, has_changes: bool, session_id: u64) -> Self {
        self.map_err(|err| {
            if has_changes {
                trc::error!(err.span_id(session_id));
                trc::JmapEvent::NotFound.into_err()
            } else {
                err
            }
        })
    }
}

impl<T: JmapObject> RecordOutcome<T> for SetResponse<T> {
    fn accept_update(&mut self, id: MaybeInvalid<Id>, will_destroy: &[Id]) -> Option<Id> {
        match id {
            MaybeInvalid::Value(id) if will_destroy.contains(&id) => {
                self.not_updated.append(id, SetError::will_destroy());
                None
            }
            MaybeInvalid::Value(id) => Some(id),
            invalid => {
                self.not_updated.append(invalid, SetError::not_found());
                None
            }
        }
    }

    fn record_create<V>(
        &mut self,
        id: String,
        result: Result<V, SetFailure<T::Property>>,
    ) -> trc::Result<Option<(String, V)>> {
        match result {
            Ok(value) => Ok(Some((id, value))),
            Err(SetFailure::Rejected(err)) => {
                self.not_created.append(id, err);
                Ok(None)
            }
            Err(SetFailure::Internal(err)) => Err(err),
        }
    }

    fn record_update(
        &mut self,
        id: Id,
        result: Result<Option<Value<'static, T::Property, T::Element>>, SetFailure<T::Property>>,
    ) -> trc::Result<()> {
        match result {
            Ok(server_set) => self.updated.append(id, server_set),
            Err(SetFailure::Rejected(err)) => self.not_updated.append(id, err),
            Err(SetFailure::Internal(err)) => return Err(err),
        }
        Ok(())
    }

    fn record_destroy(
        &mut self,
        id: Id,
        result: Result<(), SetFailure<T::Property>>,
    ) -> trc::Result<()> {
        match result {
            Ok(()) => self.destroyed.push(id),
            Err(SetFailure::Rejected(err)) => self.not_destroyed.append(id, err),
            Err(SetFailure::Internal(err)) => return Err(err),
        }
        Ok(())
    }
}

impl<P: Property> From<SetError<P>> for SetFailure<P> {
    fn from(err: SetError<P>) -> Self {
        SetFailure::Rejected(err)
    }
}

impl<P: Property> From<trc::Error> for SetFailure<P> {
    fn from(err: trc::Error) -> Self {
        SetFailure::Internal(err)
    }
}
