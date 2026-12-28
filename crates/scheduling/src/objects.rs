/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::Scheduler;
use registry::{
    schema::prelude::{Object, ObjectInner},
    types::{ObjectImpl, id::ObjectId},
};
use store::registry::write::{RegistryWrite, RegistryWriteResult};
use trc::AddContext;
use types::id::Id;

pub(crate) struct Loaded<T> {
    pub id: Id,
    pub revision: u64,
    pub object: T,
}

pub(crate) enum Saved {
    Done,
    Conflict,
}

pub(crate) struct Written<T> {
    pub saved: Saved,
    pub old: T,
    pub new: T,
}

impl Scheduler<'_> {
    pub(crate) async fn load<T>(&self, id: Id) -> trc::Result<Option<Loaded<T>>>
    where
        T: ObjectImpl + From<Object>,
    {
        self.registry()
            .get(ObjectId::new(T::OBJECT, id))
            .await
            .caused_by(trc::location!())
            .map(|object| {
                object.map(|object| Loaded {
                    id,
                    revision: object.revision,
                    object: T::from(object),
                })
            })
    }

    pub(crate) async fn load_fresh<T>(&self, id: Id) -> trc::Result<Option<Loaded<T>>>
    where
        T: ObjectImpl + From<Object>,
    {
        self.registry()
            .get_fresh(ObjectId::new(T::OBJECT, id))
            .await
            .caused_by(trc::location!())
            .map(|object| {
                object.map(|object| Loaded {
                    id,
                    revision: object.revision,
                    object: T::from(object),
                })
            })
    }

    pub(crate) fn save<T>(
        &self,
        old: Loaded<T>,
        new: T,
    ) -> impl Future<Output = trc::Result<Written<T>>>
    where
        T: ObjectImpl + Into<ObjectInner> + From<Object>,
    {
        let Loaded {
            id,
            revision,
            object,
        } = old;
        let old_object = Object::with_revision(object.into(), revision);
        let new_object = Object::new(new.into());
        async move {
            let saved = match self
                .registry()
                .write(RegistryWrite::update(id, &new_object, &old_object))
                .await
            {
                Ok(RegistryWriteResult::Success(_)) => Saved::Done,
                Ok(failure) => {
                    return Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
                        .into_err()
                        .id(id.id())
                        .reason(failure)
                        .caused_by(trc::location!()));
                }
                Err(err) if err.is_assertion_failure() => Saved::Conflict,
                Err(err) => return Err(err.caused_by(trc::location!())),
            };
            Ok(Written {
                saved,
                old: T::from(old_object),
                new: T::from(new_object),
            })
        }
    }

    pub(crate) fn remove<T>(&self, old: Loaded<T>) -> impl Future<Output = trc::Result<(Saved, T)>>
    where
        T: ObjectImpl + Into<ObjectInner> + From<Object>,
    {
        let Loaded {
            id,
            revision,
            object,
        } = old;
        let object_id = ObjectId::new(T::OBJECT, id);
        let object = Object::with_revision(object.into(), revision);
        async move {
            let saved = match self
                .registry()
                .write(RegistryWrite::delete_object(object_id, &object))
                .await
            {
                Ok(RegistryWriteResult::Success(_)) => Saved::Done,
                Ok(failure) => {
                    return Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
                        .into_err()
                        .id(id.id())
                        .reason(failure)
                        .caused_by(trc::location!()));
                }
                Err(err) if err.is_assertion_failure() => Saved::Conflict,
                Err(err) => return Err(err.caused_by(trc::location!())),
            };
            Ok((saved, T::from(object)))
        }
    }

    pub(crate) async fn insert<T>(&self, object: T) -> trc::Result<(Id, T)>
    where
        T: ObjectImpl + Into<ObjectInner> + From<Object>,
    {
        let object = Object::new(object.into());
        match self
            .registry()
            .write(RegistryWrite::insert(&object))
            .await
            .caused_by(trc::location!())?
        {
            RegistryWriteResult::Success(id) => Ok((id, T::from(object))),
            failure => Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
                .into_err()
                .reason(failure)
                .caused_by(trc::location!())),
        }
    }

    pub(crate) fn insert_with_id<T>(
        &self,
        id: Id,
        object: T,
    ) -> impl Future<Output = trc::Result<T>>
    where
        T: ObjectImpl + Into<ObjectInner> + From<Object>,
    {
        let object = Object::new(object.into());
        async move {
            match self
                .registry()
                .write(RegistryWrite::insert_with_id(id, &object))
                .await
                .caused_by(trc::location!())?
            {
                RegistryWriteResult::Success(_) => Ok(T::from(object)),
                failure => Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
                    .into_err()
                    .id(id.id())
                    .reason(failure)
                    .caused_by(trc::location!())),
            }
        }
    }
}
