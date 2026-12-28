/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! response_methods {
    (enum $name:ident: $storage:ident in $method:ident with created_ids {
        $($variant:ident($response:ty),)+
    }) => {
        response_methods!(enum $name: $storage in $method {
            $($variant($response),)+
        });

        impl $name {
            fn update_created_ids(&self, response: &mut Response) {
                match self {
                    $($name::$variant(method) => method.update_created_ids(response),)+
                }
            }
        }
    };
    (enum $name:ident: $storage:ident in $method:ident {
        $($variant:ident($response:ty),)+
    }) => {
        #[derive(Debug, Serialize)]
        #[serde(untagged)]
        pub enum $name {
            $($variant($storage<$response>),)+
        }

        impl ResponsePtr for $name {
            fn eval_jptr<R: ReferenceResults>(
                &self,
                pointer: JsonPointerIter<'_, Null>,
                results: &mut R,
            ) -> bool {
                match self {
                    $($name::$variant(method) => method.eval_jptr(pointer, results),)+
                }
            }
        }

        $(impl From<$response> for ResponseMethod<'_> {
            fn from(value: $response) -> Self {
                ResponseMethod::$method($name::$variant(value.into()))
            }
        })+
    };
}

macro_rules! single_response_methods {
    ($($variant:ident($response:ty),)+) => {
        $(impl From<$response> for ResponseMethod<'_> {
            fn from(value: $response) -> Self {
                ResponseMethod::$variant(value.into())
            }
        })+
    };
}

pub(crate) use {response_methods, single_response_methods};
