/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! request_methods {
    (enum $name:ident $(<$lifetime:lifetime>)? in $method:ident {
        $($variant:ident($request:ty) $(= $object:ident $(($any:tt))?)?,)+
    }) => {
        #[derive(Debug)]
        pub enum $name $(<$lifetime>)? {
            $($variant(Box<$request>),)+
        }

        impl $(<$lifetime>)? $name $(<$lifetime>)? {
            pub fn account_id_mut(&mut self) -> &mut Id {
                match self {
                    $($name::$variant(request) => &mut request.account_id,)+
                }
            }

            pub(crate) fn deserialize_arguments<'de, D>(
                name: MethodName,
                deserializer: D,
            ) -> Result<RequestMethod<'de>, D::Error>
            where
                D: Deserializer<'de>,
            {
                match name.obj {
                    $($(MethodObject::$object $(($any))? => Deserialize::deserialize(deserializer)
                        .map(|request| RequestMethod::$method($name::$variant(request))),)?)+
                    _ => RequestMethod::not_offered(name, deserializer),
                }
            }
        }

        impl $(<$lifetime>)? ResolveReference for $name $(<$lifetime>)? {
            fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
                match self {
                    $($name::$variant(request) => request.resolve_references(response),)+
                }
            }
        }
    };
}

pub(crate) use request_methods;
