/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    Server,
    auth::AccessToken,
    storage::batch::{DocumentBatch, Lookup, MAX_BATCH_BYTES, MAX_BATCH_DOCUMENTS},
};
use email::{
    cache::{
        MessageCacheFetch,
        email::{MessageAccess, MessageCacheAccess},
        mailbox::MailboxCacheAccess,
    },
    message::{
        messagedata::{EmailMessageData, MetadataForm},
        metadata::{ArchivedMessageMetadata, PartKind, PartSource, RawMessage},
    },
};
use jmap_proto::{
    method::{
        query::Filter,
        search_snippet::{GetSearchSnippetRequest, GetSearchSnippetResponse, SearchSnippet},
    },
    object::email::EmailFilter,
    request::MaybeInvalid,
};
use nlp::language::{Language, search_snippet::generate_snippet, stemmer::Stemmer};
use std::future::Future;
use store::{
    backend::MAX_TOKEN_LENGTH,
    search::{MAX_PLANNED_TOKENS, MAX_QUERY_LEAVES, MAX_QUERY_PLANNED_TOKENS},
};
use trc::AddContext;
use types::{acl::Acl, collection::Collection};
use utils::cheeky_hash::{CheekyHash, CheekyHashSet};

pub trait EmailSearchSnippet: Sync + Send {
    fn email_search_snippet(
        &self,
        request: GetSearchSnippetRequest,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<GetSearchSnippetResponse>> + Send;
}

struct SnippetTerms {
    terms: Vec<String>,
    language: Language,
    is_exact: bool,
}

trait MatchingPart {
    fn matching_part(&self, raw: RawMessage<'_>, terms: &SnippetTerms) -> Option<String>;
}

impl EmailSearchSnippet for Server {
    async fn email_search_snippet(
        &self,
        request: GetSearchSnippetRequest,
        access_token: &AccessToken,
    ) -> trc::Result<GetSearchSnippetResponse> {
        let terms = SnippetTerms::parse(request.filter, self.core.email.default_language)?;
        let email_ids = request.email_ids.unwrap();
        if email_ids.len() > self.core.jmap.snippet_max_results {
            return Err(trc::JmapEvent::RequestTooLarge.into_err());
        }

        let account_id = request.account_id.document_id();
        let cached_messages = self
            .get_cached_messages(account_id)
            .await
            .caused_by(trc::location!())?;
        let access = if access_token.is_member(account_id) {
            MessageAccess::All
        } else {
            MessageAccess::Mailboxes(cached_messages.shared_mailboxes(access_token, Acl::ReadItems))
        };

        let mut response = GetSearchSnippetResponse {
            account_id: request.account_id,
            list: Vec::with_capacity(email_ids.len()),
            not_found: None,
        };
        let mut not_found = Vec::new();
        let mut batch = DocumentBatch::new(MAX_BATCH_BYTES);

        for chunk in email_ids.chunks(MAX_BATCH_DOCUMENTS) {
            batch.reset();
            if !terms.is_empty() {
                for email_id in chunk {
                    if let MaybeInvalid::Value(email_id) = email_id
                        && cached_messages
                            .email_by_jmap_id(*email_id)
                            .is_some_and(|message| access.allows(message))
                    {
                        batch.request(email_id.document_id());
                    }
                }
            }

            loop {
                self.read_metadata_batch(account_id, MetadataForm::Structure, &mut batch)
                    .await
                    .caused_by(trc::location!())?;

                for email_id in chunk {
                    let email_id = match email_id {
                        MaybeInvalid::Value(email_id) => *email_id,
                        invalid => {
                            if batch.is_first_round() {
                                not_found.push(invalid.clone());
                            }
                            continue;
                        }
                    };
                    let document_id = email_id.document_id();
                    let mut snippet = SearchSnippet {
                        email_id,
                        subject: None,
                        preview: None,
                    };
                    if !cached_messages
                        .email_by_jmap_id(email_id)
                        .is_some_and(|message| access.allows(message))
                    {
                        if batch.is_first_round() {
                            not_found.push(MaybeInvalid::Value(email_id));
                        }
                        continue;
                    } else if terms.is_empty() {
                        response.list.push(snippet);
                        continue;
                    }
                    let structure = match batch.lookup(document_id) {
                        Lookup::Found(structure) => structure,
                        Lookup::Missing => {
                            not_found.push(MaybeInvalid::Value(email_id));
                            continue;
                        }
                        Lookup::Skip => continue,
                    };
                    let metadata = structure.unarchive().caused_by(trc::location!())?;

                    snippet.subject = metadata
                        .root()
                        .envelope()
                        .subject()
                        .and_then(|subject| terms.snippet(subject));

                    // Download message
                    let blob_hash = metadata.blob_hash();
                    let Some(raw_body) = self
                        .fetch_blob(&blob_hash, 0..usize::MAX, Some(metadata.size() as u64))
                        .await?
                    else {
                        trc::event!(
                            Store(trc::StoreEvent::NotFound),
                            AccountId = account_id,
                            DocumentId = email_id.document_id(),
                            Collection = Collection::Email,
                            BlobId = blob_hash.as_slice(),
                            Details = "Blob not found.",
                            CausedBy = trc::location!(),
                        );

                        not_found.push(MaybeInvalid::Value(email_id));
                        continue;
                    };
                    let raw = metadata.raw_message(None, &raw_body);
                    snippet.preview = metadata.matching_part(raw, &terms);

                    response.list.push(snippet);
                }

                if !batch.next_round() {
                    break;
                }
            }
        }

        if !not_found.is_empty() {
            response.not_found = Some(not_found);
        }

        Ok(response)
    }
}

impl SnippetTerms {
    fn parse(filters: Vec<Filter<EmailFilter>>, default_language: Language) -> trc::Result<Self> {
        let mut terms = SnippetTerms {
            terms: Vec::new(),
            language: default_language,
            is_exact: false,
        };
        let mut filter_stack = Vec::new();
        let mut include_term = true;
        let mut seen = CheekyHashSet::default();
        let mut planned = 0usize;
        let mut conditions = 0usize;

        for filter in filters {
            match filter {
                Filter::Property(
                    EmailFilter::Text(text) | EmailFilter::Subject(text) | EmailFilter::Body(text),
                ) if include_term => {
                    conditions += 1;
                    if conditions > MAX_QUERY_LEAVES {
                        return Err(SnippetTerms::too_many());
                    }
                    let (text, language) = Language::detect(text, default_language);
                    terms.language = language;
                    planned += if (text.starts_with('"') && text.ends_with('"'))
                        || (text.starts_with('\'') && text.ends_with('\''))
                    {
                        terms.add_exact(&text)
                    } else {
                        terms.add_stemmed(&text, &mut seen)
                    };
                    if planned > MAX_QUERY_PLANNED_TOKENS {
                        return Err(SnippetTerms::too_many());
                    }
                }
                Filter::Property(_) => {}
                Filter::And | Filter::Or => filter_stack.push(filter),
                Filter::Not => {
                    filter_stack.push(filter);
                    include_term = !include_term;
                }
                Filter::Close => {
                    if matches!(filter_stack.pop(), Some(Filter::Not)) {
                        include_term = !include_term;
                    }
                }
            }
        }

        Ok(terms)
    }

    fn add_exact(&mut self, text: &str) -> usize {
        let before = self.terms.len();
        self.terms.extend(
            self.language
                .tokenize_text(text, MAX_TOKEN_LENGTH)
                .take(MAX_PLANNED_TOKENS)
                .map(|token| token.word.into_owned()),
        );
        self.is_exact = true;
        self.terms.len() - before
    }

    fn add_stemmed(&mut self, text: &str, seen: &mut CheekyHashSet) -> usize {
        let mut words = 0;
        for token in Stemmer::new(text, self.language, MAX_TOKEN_LENGTH) {
            if !seen.insert(CheekyHash::new(token.word.as_bytes())) {
                continue;
            }
            self.terms.push(token.word.into_owned());
            if let Some(stemmed_word) = token.stemmed_word
                && seen.insert(CheekyHash::new(stemmed_word.as_bytes()))
            {
                self.terms.push(stemmed_word.into_owned());
            }
            words += 1;
            if words == MAX_PLANNED_TOKENS {
                break;
            }
        }
        words
    }

    fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    fn snippet(&self, text: &str) -> Option<String> {
        generate_snippet(text, &self.terms, self.language, self.is_exact)
    }

    #[cold]
    fn too_many() -> trc::Error {
        trc::LimitEvent::SizeRequest
            .into_err()
            .details("Too many search terms in one query")
    }
}

impl MatchingPart for ArchivedMessageMetadata {
    fn matching_part(&self, raw: RawMessage<'_>, terms: &SnippetTerms) -> Option<String> {
        let source = PartSource::Raw(raw);
        self.root().parts().find_map(|part| match part.kind() {
            PartKind::Text | PartKind::Html => part
                .plain_text(&source)
                .and_then(|text| terms.snippet(&text)),
            PartKind::Message => {
                let nested = part.nested()?;
                let source = self.source(nested, raw)?;
                nested
                    .parts()
                    .filter(|part| part.is_text())
                    .filter_map(|part| part.plain_text(&source))
                    .find_map(|text| terms.snippet(&text))
            }
            _ => None,
        })
    }
}
