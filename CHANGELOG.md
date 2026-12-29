# Change Log

All notable changes to this project will be documented in this file. This project adheres to [Semantic Versioning](http://semver.org/).

## [1.4.0] - 2026-12-28

Upgrade instructions:

- **Add the new permissions to the default roles.** Calendar links need new permissions, which default roles created by an earlier version do not include:
  - User and group roles: `calendarLinkPublish`.
  - User, group and administrator roles: `sysCalendarLinkGet`, `sysCalendarLinkQuery`, `sysCalendarLinkCreate`, `sysCalendarLinkUpdate` and `sysCalendarLinkDestroy`.

  Add these permissions manually using the recovery administrator or restart the server once with the environment variable `STALWART_UPDATE_ROLE_PERMISSIONS=true` to add them, then remove the variable. See [Default roles on upgraded servers](https://stalw.art/docs/auth/authorization/permissions#default-roles-on-upgraded-servers) for details.
- **FoundationDB builds:** the `libfdb_c` backend and its `foundationdb-c` Cargo feature are removed. The native client is the only one.

## Added
- Calendar links: a calendar can be published as a read-only internet calendar (ICS) at a secret address, for people without an account (#1644). A link shows busy times or event details, never guests; private events show at most their time and secret events are left out. Links are managed with `x:CalendarLink`; administrators can turn them off or limit them in the `Calendar` settings.
- OpenPGP Web Key Directory (WKD): off by default, enabled with `webKeyDirectory` on the domain and `publish` on each public key. It is served at the `openpgpkey` subdomain and the domain itself; to have automatic DNS publish the record, select the new record type `openPgpKey`. Automatic certificates without their own host names get the name added.
- Listeners: the new setting `tlsDisableGroups` turns off TLS key exchange groups (all stay enabled by default); turning off `secp384r1` helps devices that cannot repeat their first TLS 1.3 message.
- Installation script: `--version` installs a specific release, from 1.3.2 on.
- Autoconfig: with Exchange enabled, the EWS endpoint is listed after IMAP and POP3, so Thunderbird can offer an Exchange account.

## Changed
- Calendar:
  - JMAP calendar events follow JMAP for Calendars draft 36, JSCalendar 25 and the conversion draft 33: participants have one `role` and `isOwner`, and `roles` keeps only other roles, such as `attendee`.
  - `CalendarEvent/set`, `/copy` and `Calendar/set` now refuse invalid values, such as a missing `start`, a bad recurrence rule or a non-IANA `timeZone`, and `CalendarEvent/set` also dates outside `minDateTime` to `maxDateTime`. CalDAV and iCalendar import are unaffected.
  - An occurrence with a `RECURRENCE-ID` but no series with an `RRULE` or `RDATE` of the same type and `UID` is now an event of its own.
  - The conversion between iCalendar and JSCalendar changed in details, such as locations and dates without a time.
- File storage:
  - JMAP follows JMAP for File Storage draft 23. In `FileNode/query`, `depth` counts from the top level with no default limit, `text` takes no wildcards, backslashes in name and media type patterns are literal, and names sort with `i;ascii-casemap` by default.
  - `FileNode/set` no longer accepts `onExists: "newest"`, renaming, moving or destroying a folder that still has a `role`, a `role` already in use, names that are not Unicode NFC or unknown or inaccessible `blobId`s (and `parentId`s in a shared account). Case-insensitive name comparison is now Unicode canonical caseless matching.
  - `replace` never removes a folder with a `role` or anything the same call renames, moves or adds to. If moving a node out of a folder fails in the call that destroys the folder, both are kept; before, `onDestroyRemoveChildren` destroyed the node.
  - Moving a node out of a shared folder needs `mayRename` on it instead of `mayDelete` on the folder.
  - `FileNode/copy` now requires `parentId`, which may name another create of the call to copy a tree.
  - Shared metadata changes update `changed` but not the `ETag` or modification date, and WebDAV `MOVE` within an account and `ACL` no longer change the modification date.
  - `FileNode/changes` reports more changes to shared folders, and the capability no longer lists `forbiddenNodeNames` (the names are still refused).
- Cluster: a node without a shared in-memory store logs `cluster.in-memory-store-not-shared` when other nodes use the same database, and a second node can no longer take over a running server's node ID.
- Dependencies: updated to their latest releases, among them SQLite 3.55.0, jemalloc 5.4.0 and LZ4. Data stored by earlier versions stays readable.
- HTTP: a request without credentials is now the event `auth.credentials-required`, counted by `stalwart_auth_credentials_required_total`, instead of `auth.failed`. Many clients send their first request this way, so `auth.failed` counts drop and alert thresholds may need adjusting.
- JMAP:
  - A request that does not fit in the server's memory budget once parsed is now refused as a whole with 503 and a time to retry; before, single calls failed with `serverUnavailable`.
  - WebSocket rate and concurrency limits now also count push enable, push disable and invalid messages; a refused `WebSocketPushEnable` leaves push off.
- Metadata: JMAP Object Metadata follows draft 06, without Binary values. Copies take the shared metadata along only where the user has `maySetMetadata`, also over IMAP and WebDAV; without the right, a `MOVE` into another account therefore loses it. WebDAV properties are always kept.
- Performance: JMAP changes of many objects and long result references, long IMAP commands and `STATUS`, DKIM signing with several keys, contact conversion over JMAP and large FoundationDB changes are faster. A WebDAV `PROPFIND` of 2,000 files takes 80% or more less time (storage and network not counted).
- Quota: WebDAV quota properties and IMAP `GETQUOTAROOT` on a shared folder show the owner's storage only to the owner, group members and administrators; others get 403 over WebDAV and no quota root over IMAP.
- SMTP:
  - A TLS strategy with `startTls` set to `disable` no longer sends a message unencrypted if DANE, an enforced MTA-STS policy or `REQUIRETLS` demands TLS: `STARTTLS` is used, and delivery fails without it, also for `REQUIRETLS` messages to relays without TLS.
  - A hook that returns `disconnect: true`, and a milter that answers with a shutdown or connection failure, now close the session at every stage. Hooks that already send `disconnect: true` will start to close sessions.
  - Inbound sessions are stricter: `REQUIRETLS` needs TLS, `BINARYMIME` needs `BDAT`, and both are refused when chunking is disabled. Also refused are command lines over 12,288 bytes, repeated, invalid, conflicting or disabled `MAIL FROM` and `RCPT TO` parameters, and arguments after `RSET`, `DATA`, `QUIT` or `STARTTLS`. Session settings are evaluated again after `STARTTLS`.
- Spam filter: a reply in a conversation the recipient has written in is kept out of the Junk folder (`trustReplies`) only if it passes DMARC or was sent by an authenticated user.
- TLS and DMARC reports: `outboundReportSubmitter` defaults to the report domain instead of the server host name, so TLS reports name `postmaster@` that domain as contact; DSNs always name the server host name in `Reporting-MTA`. Saved settings keep their value.
- WebDAV: a `PROPFIND` or report with more than 1,000 different properties or 64 KB of unknown property names is now refused, as is any request that expands a long namespace or `xml:lang` far beyond its own size.
- Exchange:
  - EWS and ActiveSync out-of-office replies send the text for outside senders to every sender. Saving a reply only for internal senders, or one over the size limit, is refused, and Outlook for Windows shows an error.
  - A mailbox opened with Outlook for Windows gets an archive folder if it has none, and Outlook's Archive button uses it.

## Fixed
- Accounts: deleting an account or SCIM user also deletes its data when a database error interrupts the removal of its shares, and a failed recovery keeps the accounts already recovered.
- ACME: DNS-01 orders no longer fail when the zone origin is the delegated `_acme-challenge` name and the DNS provider does not host the registrable domain.
- CalDAV and CardDAV:
  - `COPY` and `MOVE` over an existing calendar, address book or item no longer fail or lose contents in several cases.
  - `COPY` and `MOVE` are now refused over an event or contact with another UID, and when moving a contact without a UID to an address book that already has it.
  - `COPY` with `Depth: 0` over an existing calendar or address book now replaces it with an empty one instead of copying the items.
  - Copies and moves to another account now need room in its disk quota, copying over an item that is in two collections counts toward the item limit, and each account's event notification limit applies to its own notifications.
  - `calendar-multiget` and `addressbook-multiget` now need the right to read items, which the Exchange permission "Folder visible" does not include.
  - Also fixed: time zones in time ranges, sync after renames, and renaming a read-only shared address book for oneself.
- Calendar:
  - Hidden guest lists (`hideAttendees`) are enforced the same way everywhere. People who do not see all guests can move, overwrite or remove such an event, or a shared calendar holding it, only if they then see no more guests, and their changes keep the others. The recipient limit for scheduling messages now applies to inviting a new delegate.
  - On such events, people without write rights can now answer, set alarms and add themselves over CalDAV where their rights allow it, and read-only users are notified over JMAP without the guests they do not see.
  - The rights to answer and invite are checked more strictly, for example when adding someone again to a date they were removed from, and some participant data from people who may only invite is refused.
  - Only participants with `isOwner` own an event: an organizer only named as such no longer counts as one if another participant is an owner (earlier events: once changed over JMAP). Events whose participants have no address get an owning organizer, so `mayWriteOwn` users can no longer change them, and `maxAttendees` counts them over JMAP.
  - Refused now: a second event with the same UID (`alreadyExists`, was `invalidProperties`), inconsistent `privacy` or `recurrenceOverrides` changes, invalid default alerts, and events in calendars that do not accept their type.
  - Free/busy (`Principal/getAvailability`) leaves out declined and delegated events, includes the owner's secret events and shows more events as confirmed. `CalendarEvent/query` with `expandRecurrences` now refuses filter operators.
  - Change notifications no longer carry the owner's alerts, keywords, color and free/busy status, and Outlook users see and change only their own reminders in a colleague's calendar.
  - Notifications now also cover guest list, invitation and draft settings, and moves between calendars.
  - Time zones and dates are handled better: for example, all-day events no longer move, and events keep their end across clock changes.
  - Updates no longer lose or change values such as nonstandard statuses, alarm triggers, recurrence rules and descriptions. An unknown `privacy` counts as private until set to `null`.
  - Also fixed: duplicate participants, snoozed all-day alarms, recurring tasks, and events with both `DTEND` and `DURATION`.
- Calendar and contacts: line breaks and separators in iCalendar and vCard names, and line breaks in media types, are now escaped. Before, they could add lines to the iCalendar or vCard data.
- Calendar scheduling:
  - External organizers' updates and cancellations now apply also when the attendee's line has `SCHEDULE-AGENT=NONE` or `CLIENT`, and saving over JMAP keeps `SCHEDULE-AGENT` and `ATTENDEE` lines in place, so answers are no longer sent by mistake or meetings cancelled.
  - A draft saved by a JMAP client sends no invitations when changed over CalDAV or a phone; once Outlook or an EWS client sends them, it is no longer a draft.
  - Guests' answers are no longer lost when two arrive at once or cross an organizer update that keeps times and dates, guests invited only to single dates of a series can answer them, and changing one date no longer sends a needless answer or decline.
  - Invitations are retried after database errors, and time zone changes now reach guests whose times move. With `sendSchedulingMessages`, every change of `sequence` is sent, and destroying an event whose cancellation cannot reach a participant is refused.
  - `Schedule-Tag` follows RFC 6638, and `If-Schedule-Tag-Match` is now checked on `COPY`, rename and unchanged `PUT`.
- Cluster: nodes that lose the coordinator connection (FoundationDB, NATS or Redis Cluster) load the changes they missed after reconnecting.
- Contacts:
  - Changing a contact over JMAP no longer loses or mixes up address time zones and coordinates, labelled organizations, phone numbers, email addresses, names or their order. Time zone names, organization names and numbers already lost have to be entered again.
  - Translations are kept and read correctly. Entries of one kind with a `PROP-ID` but no `ALTID` are now separate, so some contacts of other programs show two.
  - vCard output is more faithful to types, binary data and translations, and `CHARSET` is written only in vCard 2.1 (#3360).
- E-mail: conversations merged twice at once are no longer reported as deleted or stay split (split ones are joined when a new message links them), and `APPEND` and `Email/import` convert bare LF to CRLF except in binary content.
- File storage:
  - Destroying or replacing a folder keeps what another session just renamed or moved. Folders with the same path no longer affect each other: `onExists: "replace"` gets `alreadyExists`, and a folder with two same-named file nodes is not copied until one is renamed.
  - Copied folders, or those moved to another account, lose their special role, and the metadata of all nodes created in one call counts together against the storage limit.
- FoundationDB: very large conversations can be merged, and large removals of files, events or contacts with long names are saved.
- IMAP: `recalculateImapUid` renumbers messages under a new UIDVALIDITY (the account is locked meanwhile), the INBOX part of a folder name is accepted in any case, and `EXPUNGE`, `MOVE` and `COPY` retry more often on concurrent changes.
- JMAP:
  - Syncing clients no longer miss new or removed objects, and `/queryChanges` answers `cannotCalculateChanges` or `tooManyChanges` instead of wrong positions.
  - Calls that fail after saving some changes answer `serverPartialFail`, a failed `EmailSubmission/set` no longer leaves the message queued, `MDN/send` sets `$mdnsent`, and requests complete even if the client disconnects.
  - `maxObjectsInSet`, `ifFromInState` and mailbox depth, parent and role checks now also apply where they were missing, such as to `Email/import` and copies.
  - Now refused: duplicate Sieve script names, malformed `header:` properties, and dates that are not valid RFC 3339 with a time zone (such as `+0200`), also in filters.
  - A result reference to a path that does not exist gives `invalidResultReference` (before, the call ran without ids), and one to a `null` `updatedProperties` returns all properties.
  - Empty filter conditions now match everything, and expiry dates before 1970 count as expired.
- JMAP management API: multi-object `x:` calls that fail halfway apply what they changed at once. Filters in `x:ClusterNode/query`, offsets other than 0 or 1 in `x:Log/query` and non-object updates are now refused.
- MySQL and MariaDB: writes cancelled by conflicts or deadlocks no longer block others. As search store, searches with stop words, short words, `_` or apostrophes find matches, and fields over 64 KB are indexed up to 64 KB instead of holding up the account's queue.
- Network: on a listener bound to all addresses (`[::]` or `0.0.0.0`), `local_ip` in expressions, inbound throttles and MTA hooks is now the address the client connected to. Rules that compare it with `::` or `0.0.0.0` no longer match, and throttles with the `localIp` key count each address separately.
- POP3: `AUTH` without a mechanism, sent by some versions of Outlook, no longer counts as a scan attempt that could block the client's IP address.
- PostgreSQL: a text search with a common word such as "this" next to other words finds the messages with the other words, instead of nothing.
- RocksDB: creating or copying items with metadata or Outlook properties is no longer refused when two get the same id at once.
- Search: conditions in an OR or NOT that follow a nested group with a mailbox or keyword are no longer combined with AND.
- Sieve:
  - A multi-line `reject` or `ereject` reason is sent as a multi-line SMTP reply. A reply code at its start is used only if it starts with 4 or 5 (otherwise the reply is `503 5.5.3`).
  - `add_header` always adds one valid header, or nothing for an invalid name.
  - `redirect` works again for messages sent by the server or another account's script, such as vacation replies, bounces and reports, which were refused and filed into the Inbox when their From address was in the account's domain. A contact form message redirected without keeping a copy is no longer lost.
- SMTP:
  - Outbound delivery and the Delivery Test now verify the TLS handshake signature of servers checked with DANE; before, a server on the network path could present the certificate of the real one without its private key. Servers whose certificate cannot be used for this check, such as X.509 v1 or 1024-bit RSA, are no longer accepted (Reported by 11eggflower).
  - The Delivery Test accepts DANE-TA records, respects a TLS strategy that disables DANE, and no longer shows success despite a TLSA mismatch.
  - Only a line with a single dot ends a message, no longer a dot followed by several CR and a LF; leading dots are escaped and unescaped correctly, and an empty message is refused at once.
  - Outbound delivery counts any 2xx reply after the message data as delivered (only 250 did, so others caused duplicates) and redacts relay credentials in `delivery.raw-output` events.
  - `ORCPT` is now relayed (not for aliases, rewritten addresses and mailing lists), `ORCPT=utf-8;` is accepted and shown with type `utf-8` in bounces and Sieve, and an unrequested `NOTIFY` is no longer added.
  - A recipient lost to a failed milter connection is reported as failed, no longer as queued, when submitted over JMAP or Exchange, hooks that change only headers or recipients keep the body set by an earlier milter, and an empty replacement body empties the message.
  - `BDAT` now refuses numbers that are too large and `DATA` or `RCPT TO` after it, a malformed command ends the transaction, and a message of exactly the maximum size is accepted.
  - When the sender must match the account, address changes apply to open sessions at the next `MAIL FROM`, and the old main address is refused at once after a domain rename.
  - LMTP: every accepted recipient gets its reply, also when a filter discarded a recipient or `BDAT LAST` is refused.
- Spam filter: a newly trained model is always saved with a file system blob store, marking a message again replaces its earlier training label, and tags built from message values are written to `X-Spam-Result` without control characters and limited to 900 bytes.
- Storage: with a file system blob store, write errors are reported, failed writes leave no partial files, and replacing a blob owned by another user works.
- Tenants: changes to an account's mail, calendars, contacts or files by somebody outside its tenant now count toward the tenant's disk quota.
- TLS: SMTP, LMTP, IMAP, POP3 and ManageSieve connections now end with `close_notify`; before, strict clients reported them as cut off.
- TLS reports: failed handshakes are reported as `validation-failure`, and expired certificates and host name mismatches with their own types. Reports sent by mail are no longer blocked by the TLS problem they report: after a TLS error their next attempt is unencrypted unless `startTls` is `require`.
- WebDAV:
  - Locks are stricter: a token works only for its creator (group members may need more locks), `ACL` follows locks, `Depth: 0` locks protect a collection's item list, and a malformed `If` header is refused.
  - `LOCK` without `Depth` now covers a folder's whole contents and is refused if an item has a conflicting lock. With a body it always asks for a new lock; without one it only renews and needs a token, and renewing or removing needs a URL the lock covers.
  - `COPY` and `MOVE` no longer delete an existing folder before the new one is written, and quota now covers complete folders, but only what is copied or added.
  - When a large move, copy or removal fails halfway, the move is not repeated (which could delete the moved part), moves to another account copy everything before deleting, and clients see what was stored.
  - A calendar or address book moved over another of the same account keeps its id and sharing and replaces it as the default.
  - Sync clients now do a full sync after a collection is recreated or a folder replaced, and see overwritten items as removed.
  - A `PROPPATCH` without changes now needs the same rights as one with changes, files returned by a failed `PUT` are sandboxed, and characters that XML does not allow no longer make responses unreadable.
  - The values of headers such as `Depth` and `Overwrite` are read in upper or lower case (before, `Overwrite: f` allowed replacing the target), and `nresults` and `sync-level` with white space are no longer ignored.
- Exchange:
  - A calendar shared with "edit all, delete none" no longer lets the other user delete whole events (removing a single date still counts as an edit); calendars shared this way before show "delete own" until the owner sets them to "none" again.
  - Outlook for Windows: fixes for embedded pictures and forwarding without cached mode, items created in shared folders, meeting details, folder order and Room Finder.
  - EWS searches of the mailbox root and similar folders return an empty result instead of an error, and a top-level "Archive" folder serves as the archive folder.
  - Mail sent on behalf of a group or another address uses the `From` address as envelope sender, so it is DKIM-signed for that domain and bounces go there.
  - `maxAttendees` also applies to changes by ActiveSync and Outlook (MAPI) to the user's own meetings; larger ones cannot gain attendees. Received meetings and new Outlook events have no limit.
  - Event copies keep the hidden guest list, draft state and RSVP settings, and owners stay owners when Outlook or a phone changes their attendance type.
  - EWS: reminder times from Apple Reminders are stored (#3362), note edits from eM Client are saved, and tasks, contacts and calendar items report their size and times.
  - New Outlook for Mac no longer reports every new message as an outdated draft or keeps requesting the oldest draft.
  - EWS: a draft saved, read or flagged while it is being saved is no longer reported as missing, and flag and category changes are kept.
  - The search box of Outlook for Windows shows results in cached mode instead of an error; in online mode the error can still appear, as with Exchange.

## [1.3.2] - 2026-12-21

## Added
- Calendar scheduling: attendees can propose a new time for a meeting (iTIP `COUNTER`). The organizer receives the proposal by mail, which records only the attendee's answer, and accepts it by changing the event.
- Exchange:
  - Outlook, EWS clients and ActiveSync 16.1 devices can propose a new meeting time, and organizers see the proposal in their Inbox.
  - Files on calendar items and tasks can be added, read and removed over EWS, MAPI (Outlook desktop) and ActiveSync, and are stored as iCalendar attachments.
  - Recurring events with RDATE dates show every occurrence in Outlook, EWS clients and ActiveSync devices, and edits to them are saved on the same event.
  - EWS clients such as Outlook for Mac can save and send replies and forwards, and the original message is marked as answered or forwarded.
  - EWS scheduled send (such as Outlook for Mac's Schedule Send), mail tips for automatic replies and unknown recipients, and MarkAsJunk updates to the blocked and safe sender lists.
  - EWS and ActiveSync send read receipts, and EWS also sends "deleted" receipts, following the same consent rules as Outlook (MAPI).
  - A JSON API on the ActiveSync endpoint lists a user's ActiveSync devices, requests a remote wipe and removes devices, using the same tokens as the web admin. Users manage their own devices; cancelling a pending wipe or removing a wiped device needs `sysAccountUpdate`.

## Changed
- Calendar scheduling:
  - A note an attendee adds when answering an invitation (iCalendar `COMMENT`) is sent to the organizer in the iTIP REPLY and shown in the response e-mail.
  - A local user who answers a forwarded invitation from their own account is added to the organizer's event, unless they decline. Answers from uninvited outside addresses are still refused.
- Exchange:
  - Working hours are shared with JMAP, CalDAV and the web admin: Outlook and EWS free/busy show them, and working hours saved in Outlook or by EWS clients in the default calendar update them.
  - Meetings: notes typed when answering through EWS or ActiveSync 16.x reach the organizer, invitations forwarded from ActiveSync devices and Outlook (MAPI) can be accepted by the new recipient, and EWS meeting requests for recurring meetings include the series fields.
  - Contacts keep more fields when edited through EWS, ActiveSync or Outlook (additional IM and web addresses, phonetic names, nickname, companies, gender, office location and identifiers), and an Outlook save keeps the contact, event and task fields that Outlook does not show.
  - The address book and EWS `ResolveNames` sort names ignoring case and accents, and `ResolveNames` searches every address book of the mailbox.
  - Room finder data in the address book, EWS `FindPeople` and `ResolveNames` matches Exchange.
  - A message sent to an unknown local recipient is delivered to the other recipients and the sender gets a non-delivery report, instead of the whole send failing.
  - Outlook shows HTML task descriptions and the RTF view of HTML bodies with their formatting, lists unsorted folder views newest first, and shows the signature of S/MIME messages read over EWS.
  - Outlook for Mac compatibility: EWS and Autodiscover report Exchange 2016 CU23, which enables Schedule Send, and draft edits, sending, contact reads, free/busy lookups and streaming subscription errors are handled as on Exchange.
  - EWS serves WSDL and schema files merged from the published protocol schemas, leaves out requested fields, mail tips and configuration properties it does not know, and answers unknown operations with `ErrorInvalidOperation` instead of a SOAP fault.
  - The default maximum request size is 64 MiB (was 50 MiB), and larger EWS requests are refused with HTTP 413 before their body is read.
  - EWS recipients and senders with a blank display name are written as a bare address.
  - EWS returns item `EffectiveRights`, so Outlook for Mac enables Edit and Delete on contacts.
  - Outlook for Windows downloads a colleague's shared calendar for offline use.
  - EWS clients cannot forward a mail that has attachments.
  - MAPI keeps the read and flag state of mails moved or copied in Outlook for Windows.
  - MAPI saves edits to existing sticky notes made in Outlook for Windows.
- E-mail: `Email.maxHeaderSize` is limited to 1 MiB; larger values count as 1 MiB and log a warning.
- JMAP:
  - Calendar shares report `mayReadFreeBusy` and `mayWriteAll` when the access they grant already allows it, such as shares made over EWS and resource delegates.
  - Files created or replaced over JMAP cannot exceed `FileStorage.maxSize`, as over WebDAV, and uploads that declare more than `maxUploadSize` are refused before their body is read.
- OAuth: dynamically registered clients that ask for full access must sign in through the browser (authorization code) instead of the device authorization grant.

## Fixed
- Authorization: app passwords and API keys created or changed for another account are checked against the permissions of that account.
- CalDAV: read-only sharees of a calendar can set their own name, sort order and time zone for it, so Apple Calendar offers rename and reorder.
- Calendar scheduling:
  - A delegate who already holds the organizer's invitation accepts the delegator's forwarded REQUEST and records the delegation (RFC 5546 3.2.2.3).
  - `SCHEDULE-FORCE-SEND` is never stored, so a later edit cannot send an unwanted reply, and `SCHEDULE-FORCE-SEND=REQUEST` resends the invitation even when nothing changed (RFC 6638 7.2).
  - Attendees whose organizer asked for no reply (`RSVP=FALSE`) send no automatic REPLY.
  - A user invited together with one of their groups always answers as their own address, instead of failing at random or answering as the group.
  - An answer, counter proposal or cancellation for one date of a series kept in UTC applies to that date when the message names it in another time zone, instead of adding an extra one.
  - The same applies to all-day series and series without a time zone, which are matched by the date and time the sender sees, and an update for one date is stored with its `RECURRENCE-ID` in the form of the series.
  - When the organizer changes one date of a series, the attendee's reminders for the series also apply to that date.
  - The event size limit also applies while an update to a series is being merged.
- Calendar and contact parser: stricter handling of unknown parameters and control characters.
- Encryption at rest: a rejected `x:AccountSettings/set` update no longer applies part of the change.
- JMAP:
  - Contacts and calendar events are converted in linear time, and `ContactCard/parse` and `CalendarEvent/parse` return files over `maxSizeRequest` in `notParsable`.
  - The id and `recurrenceId` of a changed calendar occurrence follow the time zone of its series, also when the stored `RECURRENCE-ID` names another one or is in UTC.
  - `/set` and `Blob/upload` calls over `maxObjectsInSet` are refused before their creation references are resolved, which are now ordered in linear time.
  - `Principal/getAvailability` returns `forbidden` instead of an empty list when the caller may not see the principal's free/busy.
- Sieve:
  - The output of variable modifiers such as `:replace` is limited to the maximum variable size.
  - `notify` counts against the outgoing message limit, and a `mailto:` notification accepts at most 16 recipients.
- SMTP:
  - Messages sent over JMAP, EWS, ActiveSync or MAPI that the spam filter, a milter, an MTA hook or the DATA stage script discards are accepted like over SMTP, instead of being reported as failed.
  - Outgoing TLS reports always include a valid `contact-info` address, `postmaster@` the report submitter unless `contactInfo` is set, and leave out fields without a value instead of writing `null`.
  - DKIM2 verification checks `mf=` and `rt=` against the envelope exactly as received, so forwarded, aliased and mailing list mail no longer fails or has its DKIM2 chain restarted.
- Spam filter:
  - `enableSpamFilter` also applies to authenticated sessions, ClassifySpam reports unscored tags as scored, and `RCVD_VIA_SMTP_AUTH` is set for authenticated hops, which changes some inbound scores.
  - Links rewritten by a service in the `url-rewriters` list, such as Microsoft Defender Safe Links, are checked for `PHISHING` by their original destination. Existing installations need a rule set update.
- Exchange:
  - New Outlook for Mac syncs, receives new mail and changes through EWS streaming, and shows message subjects and previews. Messages it had already cached stay blank until its cache is rebuilt.
  - Outlook for Mac: meeting requests list their attendees, meeting updates reach every attendee, and notes can be saved, moved, filed by rules and emptied before the Notes folder exists.
  - Cached-mode Outlook shows calendar events, contacts and tasks changed elsewhere right away, including those in group and shared mailboxes.
  - Outlook (MAPI): moving messages between user and group mailboxes, "Send Update" for meetings sent from other clients, non-ASCII text in saved messages, changes inside attached messages and the read or unread state of a message moved right after marking it now work correctly.
  - Outlook (MAPI): updates and answers for one occurrence of a series name the right date, so other calendar programs match it, and a reminder changed or switched off for one occurrence is saved.
  - Forwarded meetings and invitations (ActiveSync, Outlook MAPI) leave out the forwarding user's own answer note, categories, color, busy status, reminder, files and guest details, and define every time zone they name.
  - Outlook (MAPI): events, tasks and contacts in a colleague's shared folder can be changed, moved and deleted right after they are created, and deleted ones go to the user's own Deleted Items.
  - Event and task descriptions edited in Outlook are saved or cleared, and HTML-only descriptions gain a plain-text version for CalDAV and JMAP clients.
  - Rules: the "my name is in the Cc box" condition, replies with a message template and the junk e-mail sender lists behave as on Exchange, and messages sent with automatic replies suppressed get no template reply.
  - Tasks: date-only tasks show on the right day in every time zone, and recurring tasks that start off their pattern begin on the first pattern day.
  - Meeting responses sent through EWS or ActiveSync reach the organizer even when no reply was requested, and a declined occurrence disappears from ActiveSync devices.
  - ActiveSync: contact edits keep the file-as name, phone numbers without a type are shown, events in group calendars can be edited, and devices are no longer woken by their own changes.
  - Custom default calendar and address book names are shown, clearing a contact's department removes it, and users without folder access can be added as delegates.

## [1.3.1] - 2026-12-16

## Added
- Exchange: EWS `GetUserConfiguration` serves `OWA.OtherMailbox` with the user's group mailboxes, so EWS clients such as Parula offer them.

## Changed
- Calendar: the default `maxAttendees` is 100 (was 20). Deployments that set it explicitly keep their value.
- Tenants: creating or moving a tenant- or account-owned object with a `File` or `EnvironmentVariable` secret now fails with a description that says why, instead of a bare `validationFailed`.

## Fixed
- Calendar:
  - An organizer's iMIP update replaces the attendee's HTML description (`STYLED-DESCRIPTION`), or removes it when the update has none, so JMAP and Exchange clients no longer show the old one.
  - RSVP links in invitations sent before 1.3.0 (`/calendar/rsvp`) work again until they expire (`httpRsvpLinkExpiry`, 90 days by default) and open the new RSVP page. Support for these links will be removed in a later release.
  - iMIP: a `text/calendar` part without the `method` Content-Type parameter is processed when its body has a `METHOD` property, so replies from Apple Calendar update the organizer's event.
  - A sharee who sees an event with `hideAttendees` restricted can no longer move it, within the owner's account, to a calendar where they would see every attendee (CalDAV MOVE, JMAP `calendarIds`, EWS and MAPI moves) (Reported by v380).
- CalDAV:
  - Principals list every address of the account (aliases and domain aliases) and the principal URL in `calendar-user-address-set`, answer `CS:email-address-set`, and omit 404 properties under `Prefer: return=minimal`, as Apple Calendar expects.
  - `PUT` enforces the advertised `max-attendees-per-instance` (calendar `maxAttendees`) with a 403, as JMAP already did; it was not checked. Over CalDAV and JMAP, an event already above the limit stays editable as long as an update does not add attendees beyond its current count. Refusals for the iTIP recipient limit also answer 403 instead of 412.
- Contacts: a name or description a group member gives one of the group's address books (JMAP, CardDAV, EWS) is also stored as the group's own, so Exchange clients show it instead of "Contacts" or "Address Book", as for group calendars. Existing group address books pick up their name the next time a member renames them.
- Docker: the Debian and Alpine runtime images apply the distribution's pending security updates at build time, so they no longer ship the base image's outdated packages (glibc CVE-2026-136270 in 1.3.0). The published images are scanned daily with Trivy.
- Domains: turning off `enable` on a domain now stops it from accepting mail and its accounts from signing in with its addresses, as if the server did not host it; the setting was ignored.
- Exchange:
  - Calendar and task HTML bodies are now filtered like mail HTML before they reach EWS, MAPI and ActiveSync clients, so HTML in an external organizer's invitation is no longer passed through as received.
  - MAPI change notifications no longer skip a calendar event or task whose id matches the id of a calendar, so cached-mode Outlook syncs new events created over JMAP, CalDAV or EWS instead of missing them until the next change in that folder.
  - EWS CreateItem with MimeContent applies `ToRecipients`, `CcRecipients` and `BccRecipients` per type as Exchange does, so the To and Cc recipients in the MIME are no longer dropped when Thunderbird sends the Bcc as an element.
  - ActiveSync Sync answers status 12 (folder hierarchy changed) before any of the requested folders is synced, so a client that repeats a Sync answered with 12 no longer makes the server reload the same messages from the blob store on every attempt.
  - EWS GetFolder of the distinguished `archive` folder creates the Archive folder when the account has none, as Exchange does, so the new Outlook for Mac no longer stops after its first folder lookup.
- FreeBSD: the release binary bundles RocksDB instead of linking `librocksdb.so` from the `latest` pkg repo, so it runs on hosts using the `quarterly` repo or without the `rocksdb` package.
- HTTP: the trace-level `http.request-body` event redacts the `Authorization`, `Proxy-Authorization` and `Cookie` headers (keeping the auth scheme), so trace logs no longer contain passwords, bearer tokens or session cookies (security hardening).
- Login page: a sign-in already in progress or redirecting can no longer be submitted a second time (TOTP auto-submit followed by a click or Enter sent two `POST /api/auth`, breaking OIDC brokers with `already_logged_in`).
- MySQL: counter updates no longer fail with `ERROR 1264 Out of range value for column 'v'` when a counter result is negative, which blocked every queued message once a queue quota counter had drifted below zero.
- vCard: 4.0 dates and times in ISO 8601 extended form (`BDAY:1980-04-15`, `1980-04-15T10:30:00Z`) keep the day and time; they were stored as `1980-04`. Values that cannot be read in full are kept as text instead of being shortened.
- Search: low-confidence language detections no longer decide the language a document is stemmed with; `defaultLanguage` is used instead, so identical words in related messages are indexed alike.
- Sieve: user scripts' `:regex` tests, flag actions and regex compilation count against the script's scan limit, and user scripts can no longer use look-around, back-references or atomic groups in `:regex`, which could take time quadratic in the message size (Reported by v380).
- SMTP:
  - Outbound delivery verifies the MX certificate against WebPKI for domains with an enforced MTA-STS policy whose MX publishes only unusable DNSSEC TLSA records; it was not verified at all.
  - DMARC failure and aggregate reports are sent to at most the first five `ruf` or `rua` addresses of a record.
  - Unauthenticated mail without a From header and without a DMARC author domain is rejected, like mail whose From has no valid address (Reported by v380).
  - Header parsing memory is bounded by mail-parser 1.0.6's header limits, and messages that reach them are rejected (Reported by v380).
- Tenants:
  - Tenant administrators no longer see principals, free/busy or working hours of other tenants through WebDAV principal `PROPFIND`, JMAP `Principal/getAvailability`, CalDAV free/busy requests and EWS `GetUserAvailability`; addresses of other tenants answer like unknown ones (Reported by Dartagnan Ossama).
  - Moving an account to another tenant removes the shares it gave to or received from accounts outside its new tenant; they kept working across tenants. Shares left over from earlier moves must be removed by the owner.

## [1.3.0] - 2026-12-14

Upgrade instructions:

- **Add the new permissions to the default roles.** Booking pages, meeting polls and video providers need new permissions, which default roles created by an earlier version do not include. Restart the server once with `STALWART_UPDATE_ROLE_PERMISSIONS=true` to add them, then remove the variable.
- **Upgrade the WebUI to version 2.3.0**, which is required to manage booking pages, polls and video providers.
- **RSVP links** in invitations sent by earlier versions (`/calendar/rsvp`) no longer work.

## Added
- Booking pages:
  - Public scheduling pages for one-on-one, collective, round-robin, group and resource bookings, with schedules, notice and buffer rules, daily caps, questions, guests, email verification, approval, reminders and self-service reschedule and cancel links.
  - Page templates assigned to accounts, co-hosts, and booking management by calendar delegates.
  - JMAP objects `x:BookingProfile`, `x:BookingPage`, `x:Booking` and the computed `x:BookingSlot` for querying offered times.
- Meeting polls: date and availability polls with public voting pages, comments, reminders and manual or automatic finalising into a calendar event that invites the participants (`x:Poll`, `x:PollResponse`).
- Video meetings: Zoom, BigBlueButton, Jitsi, Galène, MiroTalk, OpenVidu and URL template providers create rooms for bookings and polls, with separate host and guest links. Providers can be server-wide or per tenant.
- Public booking, poll and RSVP pages follow the branding, are translated into 37 languages and are protected by rate limits and a proof-of-work challenge.
- Tenants: the `tenantTrustedDestinations` system setting lists the private addresses, networks and host names that tenant-owned DNS servers, ACME providers, OpenID Connect directories, video providers and branding images may connect to.
- LDAP: Active Directory `proxyAddresses` values with an `smtp:` prefix (any case) are read as addresses, so they can be used as email aliases.
- Exchange: EWS serves contact photos as `IsContactPhoto` attachments (GetItem, GetAttachment) and sets or removes them with CreateAttachment and DeleteAttachment, so Apple Contacts can show them.

## Changed
- OpenID Connect: the `trustedProvider` directory setting is removed. List the issuer's host name or address in `tenantTrustedDestinations` instead.
- Calendar: RSVP links use `/rsvp#i=...` and the `httpRsvpUrl` setting is removed. `book`, `poll`, `video` and `rsvp` are reserved application path prefixes.
- Sign-in page: a language picker on the first step, and a `lang` URL parameter that overrides `ui_locales`.
- ACME: new certificate keys use ECDSA P-384 instead of P-256, as Let's Encrypt now recommends.

## Fixed
- Authorization: changing the default role ids and reloading settings applies the new roles to accounts with cached sessions at once.
- Calendar:
  - A JSCalendar `sentBy` address converts to and from a `mailto:` SENT-BY URI.
  - A cancelled instance of a recurring event keeps its duration and participants on the attendee's copy.
  - An RSVP link only updates the attendee's copy organized by the link's organizer, not another event with the same UID.
  - A JSCalendar description with `descriptionContentType` `text/plain` is stored as `DESCRIPTION`, and any other type adds a derived plain-text `DESCRIPTION` next to `STYLED-DESCRIPTION`, so invitations, CalDAV clients and Exchange show it (participant descriptions too).
- DNSSEC: signed RRsets whose RDATA names contain uppercase letters, such as mixed-case MX host names, are put in canonical order before validation and no longer fail with "DNSSEC validation failed".
- Exchange:
  - EWS `InternetMessageHeaders` decodes RFC 2047 encoded-words in address headers and Subject, so Apple Mail no longer shows raw `=?UTF-8?...?=` sender names.
  - The address book returns each mailbox's home database, so Outlook opens a room or equipment calendar for its delegates instead of showing only free/busy.
  - HTML bodies of calendar items and tasks written over EWS, MAPI or ActiveSync are kept as HTML (`STYLED-DESCRIPTION` with a derived plain text) instead of being flattened, and are served back as HTML. Outlook shows task bodies as plain text.
  - EWS calendar and task times without a UTC offset are read in the item's time zone, then the `TimeZoneContext`, then UTC, instead of being refused (Evolution can create events).
  - ActiveSync 16.x sends `InstanceId` in calendar exceptions and Sync responses as a Compact DateTime, so Nine no longer loops on calendar sync.
  - Moving mail, events or contacts out of a shared folder over MAPI or EWS requires read access to the source, and the Outlook Junk E-mail rule only changes the blocked and safe sender lists when the app password or API key has those permissions (Reported by v380).
- HTTP:
  - Cross-origin or non-JSON sign-in requests and client secrets sent by cross-origin browser requests are refused without counting as failed logins, so a web page can no longer get its visitors' IP addresses banned.
  - Over-long request lines and headers (414 and 431) no longer count toward the scan ban.
  - WebUI and other application pages send `X-Frame-Options: DENY` and `frame-ancestors 'none'` to prevent clickjacking.
- IMAP: shared mailboxes no longer carry special-use attributes (`\Sent`, `\Trash`...) in `LIST` or `/private/specialuse`, so clients such as Samsung Mail no longer pick another account's Sent or Trash folder.
- JMAP:
  - `EmailSubmission` `smtpReply` is an SMTP reply string (`250 2.1.5 OK`), with a synthetic reply for non-SMTP outcomes.
  - A WebSocket opened with an OAuth access token is closed when the token expires.
  - EventSource, WebSocket and push subscription notifications only cover data types the app password or API key may read.
  - A WebSocket is closed when the account's group memberships or permissions change, so a removed member stops receiving the group's push notifications.
  - `ParticipantIdentity/get` and `/changes` honour `accountId`, so resource delegates and other users holding `schedulingReply` see the account owner's identities and can RSVP for them.
- Sharing: a mailbox sharee can no longer grant rights it does not hold itself, over JMAP `Mailbox/set` or IMAP `SETACL`.
- Sieve: `is_intersect`, `:matches` wildcards and case-insensitive `:contains` no longer take time quadratic in the message size; glob backtracking counts against the script's scan limit (Reported by v380).
- SMTP:
  - The DELIVERBY and FUTURERELEASE expiry is no longer reset to the schedule default after a temporary failure.
  - DMARC uses the author domain a mail client shows: a control character in a `From` address makes it invalid, a comment or folded line inside the domain no longer cuts it short, and unauthenticated messages whose `From` gives no valid author domain are rejected.
- Spam filter: text under an element with `font-size:0` (as in MJML templates) is visible again when a descendant sets a size, so the AI classifier no longer skips such mail as having no content.
- TLS: a certificate reload that cannot read the registry keeps the loaded certificates instead of falling back to the self-signed one until restart.
- WebDAV (Reported by v380):
  - COPY of a whole calendar and MOVE of an event into another account apply the hidden attendees view, as a single event COPY already did.
  - An ACL grant naming a principal by account id (`/dav/pal/_<id>/`) is refused unless the caller may already see that principal or it already holds a grant.
  - The `acl-principal-prop-set` REPORT requires the collection's PROPFIND permission.
  - A PUT that fails with 412 only returns the stored resource for `Prefer: return=representation` when the caller may read it.

## [1.2.4] - 2026-12-07

Upgrade instructions:

- **Add the new permissions to the default roles.** Branding and messaging gateways need new permissions, which default roles created by an earlier version do not include:
  - Administrator role: `sysBrandingGet`, `sysBrandingUpdate` and `sysMessagingGateway*`.

  Add these permissions manually using the recovery administrator or restart the server once with the environment variable `STALWART_UPDATE_ROLE_PERMISSIONS=true` to add them, then remove the variable. See [Default roles on upgraded servers](https://stalw.art/docs/auth/authorization/permissions#default-roles-on-upgraded-servers) for details.
- **Upgrade the WebUI to version 2.2.0**, which is required for the branding settings.

## Added
- Branding: 
  - Server, tenant and domain branding for the login, consent, device and RSVP pages and for calendar invitation and alarm emails. 
  - SVG and WebP logos are converted to PNG for emails. A brand without a usable image shows its display name instead.
- Alerts: 
  - Each metric alert has one notification channel: email, SMS, WhatsApp, Telegram, Matrix, Slack, webhook (Slack, Discord, Microsoft Teams, Google Chat or JSON, optionally HMAC-signed), ntfy, Gotify or PagerDuty.
  - Messaging gateways for Twilio (SMS and WhatsApp templates), generic HTTP SMS, Telegram bots, Matrix, the WhatsApp Cloud API and Slack apps, each with an optional rate limit.
- Configuration migrations run once at startup, tracked by a configuration version and guarded by a cluster lock.
- Exchange: Apple Notes on macOS can create and edit notes over EWS.
- Sieve: trusted functions `is_local_account`, `account_id` and `has_permission`, so an RCPT-stage script can refuse accounts without the `emailReceive` permission.

## Changed
- Groupware: folder names, UIDs and DAV resource names are kept unique with database claim keys instead of in-memory locks.
- Branding: the `logo` settings of tenants, domains and the Enterprise settings move to their branding settings, and existing logos are migrated on first start.
- Calendar: the `emailTemplate`, alarm `template` and `httpRsvpTemplate` overrides are removed. Emails and the RSVP page use the built-in templates with the configured branding.
- Alerts: the `emailAlert` property is renamed `channel`. Existing email alerts keep working as the email channel, but JSON using the old name must be updated.
- Exchange: ActiveSync devices see the Junk folder as "Junk Email", whatever its name on the server, so iOS Mail uses it as its spam folder.

## Fixed
- Exchange:
  - One-off appointments added from ActiveSync devices that send their time zone as rules keep their named time zone instead of UTC.
  - Mail sent with a From that holds only the account's own address gets the account's display name.
  - Outlook for Mac can mark read, move and delete mail over EWS: an UpdateItem that also sets Importance or Sensitivity is no longer refused.
- Calendar:
  - Invitation, RSVP and alarm emails describe only the first recurrence rule and list each valid recurrence time, day, month and position once, so rules with many repeated or out-of-range values can no longer exhaust memory or flood the queue.
  - Participant identities for addresses the account no longer owns are removed, so events organized after an address change send invitations again.
- IMAP: pipelined FETCH responses to Apple Mail are returned in request order, so attachment downloads on iOS no longer fail.
- JMAP:
  - Uploads to an account the user does not own return 403 with a hint to upload to their own account, and unknown accounts return 404, instead of a generic 400.
  - ShareNotification `name` holds the shared object's name, a requested `name` is no longer null, and the default properties list it once.
- MTA:
  - The live delivery test no longer connects to loopback addresses, and both it and the queue also refuse IPv4-mapped loopback and unspecified addresses (Reported by Vinay Sharma).
  - Inbound DMARC, TLS and ARF report analysis bounds report parts, index words, ARF entries, zip directories and logged values, and runs off the async runtime, so crafted reports can no longer exhaust memory or stall SMTP sessions (Reported by helixnebulatech).
- Search: new Elasticsearch indexes skip `From`, `To` and `Subject` values too long for a keyword term instead of rejecting the whole message.
- WebUI: archived item fields set by the server are shown read-only, so users without the Impersonate permission can restore their archived items again.

## [1.2.3] - 2026-12-03

## Added
- DKIM: configurable RSA key size for generated keys (`rsaKeySize`: 2048, 3072 or 4096 bits).
- Archiving: deleted calendar events, contacts, files and Sieve scripts are archived and can be restored, each with its own retention setting.
- Setup wizard: "Publish MX record and receive mail here" option, so a domain that receives mail elsewhere does not get MX, SPF, DMARC and MTA-STS records for this server.
- MTA: users can send from sub-addresses of their own addresses (`jane+shop@example.com`) with `mustMatchSender` enabled.
- Exchange: EWS folder permissions, so Outlook for Mac can view and change folder sharing.

## Changed
- Archiving: `archiveDeletedItemsFor` is renamed `archiveDeletedEmailsFor` and applies to email only. Stored settings are kept, but JSON using the old name must be updated.
- Sieve: `sieve.unexpected-error` events include the `source` of the message that could not be queued.
- DNS: automatic DNS management republishes the affected records when `mailExchangers`, `publishRecords`, `dnsServerId` or `origin` change (#3355).

## Fixed
- JMAP:
  - Concurrent thread merges no longer swap messages between threads or leave some behind.
  - `Blob/lookup` reports unparseable blob ids in `notFound`.
  - `Quota/query` now applies filters, sorting and paging.
  - `ShareNotification/query` handles `after` dates in the future and sorting by `created`.
  - The Blob capability advertises the correct `maxDataSources` and `maxSizeBlobSet` limits.
  - Destroying an email in a shared account requires `mayRemoveItems` on all its mailboxes (Reported by v380).
  - `Mailbox/set` returns the stored name when it trims whitespace.
  - WebSocket sessions answer a Close frame instead of dropping the connection.
  - `ClassifySpam` and `TroubleshootDmarc` actions return an `id`, so `stalwart-cli` no longer fails with `created object missing id`.
  - The session's `mayCreate*` flags are only `true` where the user has the matching create permission.
  - Quotas are only listed for the capabilities named in `using`.
- Exchange:
  - EWS calendar items keep `AllowNewTimeProposal`, `IsResponseRequested` and their time zones, and get the default 15 minute reminder.
  - MAPI: unsaved changes on one message handle are no longer visible through other handles.
  - MAPI: the Microsoft Remote Connectivity Analyzer Mail Store test no longer fails with ecRpcFormat.
  - MAPI: classic Outlook can accept meeting requests.
  - EWS, ActiveSync and MAPI enforce the create, update and destroy permissions of app passwords, API keys and roles (Reported by v380).
- Auth:
  - Open sessions end when their OAuth grant is revoked or their app password or API key expires (Reported by v380).
  - `auth.failed` events from OIDC, LDAP and SQL directories include the account name.
- Calendar:
  - `hideAttendees` is enforced over CalDAV, EWS and MAPI (Reported by v380).
  - Concurrent creates with the same UID no longer store duplicate events or contacts.
- WebDAV: `calendar-multiget` and `addressbook-multiget` return each resource once, so repeating an href can no longer inflate the response (Reported by Dmitry Shirokov).
- Contacts: vCard `TYPE` values such as `INTERNET` are preserved, and vCard 3.0 `TYPE=PREF` converts to `pref`.
- MTA:
  - The failed-RCPT auto-ban counts only the connecting client's own failures (Reported by Dmitry Shirokov).
  - Envelope addresses that need quoting are relayed quoted, and addresses with control characters are refused.
  - Locally submitted messages with non-ASCII envelope addresses are relayed with `SMTPUTF8`.
  - Oversized DMARC and TLS reports can no longer exhaust memory; reports above `maxInboundReportEntries` (100,000) are rejected (Reported by Dmitry Shirokov).
- Registry: `#creation-id` references are accepted in `blobEncryptionKey`, `backupEncryptionKey` and `delegateIds`.
- Storage: RocksDB backups and restores work when the database directory is a volume mount point, as in default Docker and script installs.
- Search: crafted PDF attachments can no longer exhaust memory during indexing (Reported by Dmitry Shirokov).
- Archiving: changing `archivedUntil` on an archived item no longer schedules a restore.
- DKIM: signatures that do not cover `From` or that repeat a tag fail verification.
- DNS: OVH no longer adds duplicate SPF records, and hosting.de, netcup and Route53 updates no longer fail.
- Build:
  - `--features foundationdb` at the workspace root no longer links `libfdb_c` (use `-p stalwart` or `stalwart/foundationdb`).
  - The `directory` crate builds with a single SQL backend, and builds without `enterprise` skip SCIM.
- IMAP: pipelined FETCH responses no longer corrupt large FETCH literals, which made Apple Mail drop the connection.

## [1.2.2] - 2026-11-30

After upgrading, update the spam filter rules to version 3.0.5 or later by running a `SpamFilterMaintenance` task with `maintenanceType` set to `updateRules`, so the new QR code tags are scored. SMTP relay routes configured with `authUsername` and `authSecret` must have their credentials re-entered in the new `auth` setting after upgrading, as the old fields are not carried over.

## Added
- Storage:
  - Online backups of RocksDB and SQLite data stores, on a schedule or as a `backup` maintenance task, to a directory or to S3-compatible storage (write only), compressed and optionally encrypted with a SymmetricKey, with optional size or full verification (#490).
  - Mirrored blob store, which keeps every blob in two blob stores of any type, such as two S3 providers or S3 and a filesystem.
- Spam filter:
  - QR codes in image attachments, inline images, `data:` URIs, HTML tables and Unicode block characters are decoded (#1034).
  - Tenant admins can list, view and delete the spam training samples of accounts in their own tenant; adding samples for other accounts stays reserved to server administrators.
  - With `trustReplies` enabled, an iMIP update, reply or cancellation about an event already in the recipient's calendars is kept out of Junk when it comes from an authenticated sender who is a participant of the stored event.
- MTA: 
  - Relay routes authenticate with OAuth 2.0 (XOAUTH2 or OAUTHBEARER) through the new `auth` setting.
  - Expressions: `%` modulo operator, with the same precedence as `*` and `/`. (#2914).
- JMAP:
  - The maximum size of Identity `textSignature` and `htmlSignature` is now configurable with `maxSignatureSize` in the JMAP settings, and the default goes from 2 KB to 100 KB so signatures with an inline logo fit (#2478).
  - Mailing lists can be listed read-only in `Principal/get` and `Principal/query` as `group` principals with their address and description, without members, when the new `listMailingLists` sharing setting (off by default).
  - Blob downloads honour a single HTTP `Range` (`206` with `Content-Range`, or `416`) and carry a strong `ETag` checked by `If-Range`.
- Server:
  - `SIGHUP` reloads TLS certificates and settings on the local node, so `systemctl reload stalwart`, `docker kill -s HUP` or an ACME client deploy hook can pick up new certificate files without admin credentials or a restart (#352).
  - A warning is printed at startup when `STALWART_RECOVERY_ADMIN` is set outside recovery mode, as a reminder that this administrator account bypasses two-factor authentication.
- Telemetry:
  - `message-ingest.*` events carry the JMAP email id (`id`), so a webhook consumer can fetch a new message with `Email/get` without an `Email/query`.
  - Stored traces can be searched by account name, which is now indexed with the other trace keywords.
  - The log viewer (`x:Log/query`) filters entries by level, by event (an exact event id such as `smtp.connection-start`, or a family such as `smtp`) and by time window, and a time window stops reading the log files once it reaches entries older than its start.
- TLS:
  - Listeners can require a client certificate issued by trusted certificate authorities, with optional revocation lists (`tlsClientAuth`, implicit TLS only) (#2331).
  - SMTP relay routes, PostgreSQL, MySQL and LDAP accept custom TLS settings (`tlsSettings`): trusted certificate authorities, revocation lists, hostname verification and a client certificate (#277, #2331, #2380).
- CalDAV:
  - Apple's `calendar-color` and `calendar-order` properties are now the calendar's JMAP `color` and `sortOrder`.
  - `{account}` in the `defaultDisplayName` of the Calendar and AddressBook settings is replaced with the account name when the default calendar and address book are created.
- IMAP: `COMPRESS=DEFLATE` (RFC 4978) compresses commands and responses for clients that ask for it.
- Exchange: group mailboxes are available over EWS and ActiveSync. Members see a Shared Folders folder with one folder per group, holding its mail, calendars and contacts, in Apple Mail, Calendar and Contacts and on ActiveSync devices.

## Fixed
- MTA:
  - Delivery status notifications keep the `message/delivery-status` part 7-bit US-ASCII as RFC 3464 requires: non-ASCII diagnostic text, such as a Sieve `ereject` reason, is sent as an RFC 2047 encoded word
  - Outbound OAUTHBEARER authentication sends the GS2 header and key/value framing required by RFC 7628 instead of the bare token.
  - An authenticated submission session is closed with `421 4.7.0` at its next MAIL FROM, DATA or BDAT once the account loses access.
  - Sub-addressing is applied wherever a local address is looked up, as delivery already did: `is_local_address` is true for `user+tag@` on a local domain.
  - Delivery status notifications, the Sieve `reject` MDN and local delivery failures report the recipient address the sender used instead of the address it was rewritten to by an alias, masked address, sub-address, catch-all.
  - Masked addresses are delivered only for the exact address that was handed out (or the same local part on an alias of its domain); the same identifier with another prefix or on another hosted domain is now refused as an unknown recipient.
- Sieve:
  - Vacation replies and `reject` MDNs for mail sent to an alias, sub-address, masked address or catch-all of the account now come from that address, without the account's display name and DKIM-signed for its domain.
  - A `redirect` of an unauthenticated message (neither submitted nor passing DMARC) whose From address belongs to the account's own organizational domain is dropped and the message filed into the Inbox.
  - Accounts without the `emailSend` permission no longer send mail through Sieve.
- Calendar:
  - An iMIP message queued for an account that was deleted before it was sent is now dropped as obsolete instead of being retried for three days.
  - The display name in the `From` header of iMIP messages is the `CN` the organizer or replying attendee has in the iTIP message, so invitations sent from an alias or role address no longer show the account owner's personal name.
- TLS:
  - A TLS listener whose configuration fails to load at startup is no longer started without TLS, and no longer prevents the following listeners from getting theirs.
  - A certificate loaded from a file is no longer deleted from the registry when the file holds an expired certificate.
  - A certificate whose private key cannot be loaded no longer displaces a valid certificate for the same name, and no longer updates its stored expiry, issuer and names.
- ACME: renewal scheduling and `reuseKey` ignore expired certificates loaded from files.
- Autoconfig: the provider logo in the PACC document (`/.well-known/user-agent-configuration.json`) now has its `content-type`, derived from the file extension of the logo URL.
- Spam filter:
  - `SPOOF_DISPLAY_NAME` no longer compares the display-name address with the envelope sender when it matches a DMARC-authenticated From.
  - The `SUSPICIOUS_RECIPS` similarity check compares at most the first 50 To and Cc addresses, and `RCPT_IN_SUBJECT` and `RCPT_LOCAL_IN_SUBJECT` search the first 1 KiB of the subject.
  - Pyzor queries use a connected socket and a random thread id, and only accept the reply from the Pyzor server that carries the same thread id, so spoofed UDP datagrams can no longer change Pyzor results.
- IMAP:
  - STARTTLS is only advertised and accepted before authentication; after login it gets a tagged `BAD` (Reported by Hebin Lv (吕贺彬), Beijing University of Posts and Telecommunications).
  - `RENAME INBOX` is refused with `NO [CANNOT]` instead of replying OK without moving anything (Reported by Hebin Lv (吕贺彬), Beijing University of Posts and Telecommunications).
  - IDLE reports changes that arrived while the session was between commands as soon as it starts, and repeats once an `EXISTS` that was sent inside another command's response.
  - `STORE` and `APPEND` reject the `\Recent` flag with a tagged `BAD` instead of storing it, as RFC 3501 requires (Reported by Hebin Lv (吕贺彬), Beijing University of Posts and Telecommunications).
  - `SEARCH HEADER Message-ID` (and `In-Reply-To`, `References`, `Resent-Message-ID`) finds messages when the value includes the angle brackets, and so does the JMAP `header` filter (Reported by Hebin Lv (吕贺彬), Beijing University of Posts and Telecommunications).
- IMAP, JMAP, Sieve, Exchange: mailbox names containing control characters, such as a line break, are refused when a mailbox is created or renamed over IMAP, JMAP, Sieve `fileinto :create`, EWS, ActiveSync or MAPI.
- IMAP, POP3, ManageSieve, SMTP: after an account change that leaves its permissions unchanged, an open session renews its access token once and keeps it.
- Registry:
  - Inline secret keys containing a line break or other control character are rejected.
  - Domains and addresses under the special-use TLDs `example`, `invalid` and `alt` and the DN42 overlay TLD `dn42` are accepted.
  - Tenant names are unique, so two tenants can no longer share a name and show up as the same entry in tenant pickers.
- JMAP:
  - `EmailSubmission/set` refuses with `cannotUnsend` to cancel a submission already delivered to one of its recipients, and removes the queued message again when the submission record cannot be saved.
  - Identities created automatically for an account without a description get an empty name instead of the account login.
  - `Mailbox/get` returns `shareWith` when `properties` is null, `urn:ietf:params:jmap:mail:share` is listed in the session capabilities, and `shareWith` is `null` for a mailbox, calendar or address book that is not shared.
  - Creating an `EmailSubmission` requires the `emailSend` permission (Reported by v380).
  - A push subscription's `emailPush` requires `jmapEmailGet` and stops when the account loses it, and a member removed from a group stops receiving the group's pushes (Reported by v380).
  - `Calendar/changes` and `AddressBook/changes` list both the old and the new default after `onSuccessSetIsDefault`, and `AddressBook/set` reports `isDefault` on both.
  - `CalendarEventNotification/set`, `ShareNotification/set`, `VacationResponse/set`, `ShareNotification/get` and the `x:` registry methods report ids in a format the server does not use as `notFound` instead of leaving them out.
  - The session state is the same on every cluster node and across restarts, so clients behind a load balancer no longer refetch the session on each node switch.
  - `sentAt` and `header:Date:asDate` are `null` for a message whose `Date` header holds an out-of-range day, time or year (including a day past the end of the month).
  - `x:Log/query` with `limit` 0 returns no ids without reading the log files, instead of scanning every log file and returning all ids.
- Cluster: push subscriptions created or renewed at runtime are no longer registered and delivered by nodes without the `pushNotifications` task.
- Exchange:
  - MAPI: requests with `Content-Type: application/octet-stream` are accepted, so the Microsoft Remote Connectivity Analyzer address book test no longer fails with Invalid Header.
  - EWS: `FindItem`, `GetItem`, `SyncFolderItems`, `ExecuteSearch`, `FindConversation` and `GetConversationItems` read message headers in batches instead of one store read per message, making listings with the Default shape several times faster.
  - MAPI: Outlook in Cached Exchange Mode now removes calendar events and contacts deleted from another client without an Update Folder, and calendar and address book folders report their item count instead of 0.
  - EWS, ActiveSync, MAPI, NSPI, OAB and Autodiscover hide the data types whose JMAP read permission the app password, API key or role lacks, as they already did for OAuth scopes (Reported by v380).
  - A renamed default calendar or address book keeps its name in Outlook, Apple Calendar and on ActiveSync devices instead of showing as Calendar or Contacts; an untouched default keeps the standard name.
  - EWS: an authenticated GET or HEAD on `/EWS/Exchange.asmx` now answers with a service page instead of 405, so Outlook for Mac can add the account.
  - EWS: `FindItem` with a `QueryString` (AQS) now searches the folder's full-text index instead of returning every item, and `/EWS/Services.wsdl` with its schemas is served again as Exchange does, for DavMail setups that point at the WSDL.
  - ActiveSync: a new Ping ends the same device's previous Ping, as Exchange does, so an iPhone no longer fills the account's concurrent request limit with its own Pings and blocks sending.
  - MAPI: folders created or renamed from another client now reach Outlook in Cached Exchange Mode without a restart, through hierarchy row notifications carrying the parent folder's new hierarchy revision.
  - MAPI: the NSPI `GetAddressBookUrl` request returns the address book URL with `?MailboxId=`, the same URL Autodiscover advertises, as Exchange does.
  - MAPI: the NSPI `GetMailboxUrl` request returns the mailbox URL with `?MailboxId=`, taken from the server DN as Exchange does.
  - MAPI: a message saved without a body reports `PidTagNativeBody` 0 (undefined) instead of plain text, recipients keep their order across a save when To, Cc and Bcc are interleaved, and `RopReadRecipients` on a handle opened before the message had recipients answers `ecNotFound` instead of rows without columns.
  - MAPI: folders created at the top of the mailbox or deleted from another client now appear and disappear in Outlook in Cached Exchange Mode without a restart, through hierarchy row added and row deleted notifications.
  - MAPI: a message saved with only a rich text (RTF) body reports `PidTagNativeBody` 2 (RTF) and `PidTagRtfInSync` true instead of plain text, and Outlook in Cached Exchange Mode receives its body as RTF; opaque S/MIME messages report `PidTagNativeBody` 0, as Exchange does.
  - EWS, ActiveSync, MAPI: a task folder created under Tasks before the account has a task list is now placed under the new default task list instead of the top of the mailbox, so a hierarchy sync rooted at Tasks reports it.
  - ActiveSync: a task recurrence whose `Start` is before 1601 (such as `0001-01-01`, an unset .NET date) is refused with Sync status 6 instead of being accepted.
  - MAPI: a draft resaved with a new rich text (RTF) body no longer keeps its previous plain text or HTML body.
  - MAPI: forward and delegate rule recipients read back with their reserved byte set to 0, as Exchange 2010 and later return them.
  - MAPI: `PidTagBodyContentLocation` and `PidTagBodyContentId` are sent as the `Content-Location` and `Content-ID` of the message body part and read back from it, so they survive submission and delivery as on Exchange.
- WebDAV: `sync-collection`, `expand-property` and `principal-match` reports require the same per-collection permission as `PROPFIND` (Reported by v380).
- HTTP:
  - The permissive CORS policy allows the `Cache-Control` request header, in OPTIONS preflights as well as in regular responses, so browser JMAP clients that send it pass the preflight.
  - The management API reads a request body only for the login and calendar RSVP endpoints, limited to 64 KiB, instead of buffering up to 1 MiB for any POST under `/api` before authentication.
- Listeners: a `[::]` listener also accepts IPv4 clients on FreeBSD, and on Linux hosts with `net.ipv6.bindv6only=1`.
- Search:
  - PostgreSQL and MySQL: negated searches (IMAP `SEARCH NOT`, JMAP `NOT` filters) now also match messages that lack the searched field, such as `NOT FROM x` on a message without a From header or `NOT HEADER X-Foo bar` on a message without that header.
  - PostgreSQL: exact header searches, such as a lookup by `Message-ID`, use the header index instead of reading every message of the account.
  - PostgreSQL: at startup, search table indexes are only created when missing.
  - PostgreSQL and Elasticsearch: From, To, Cc and Bcc searches match part of an address.
- Auth:
  - Authentication errors no longer log the presented credential: an undecodable bearer token, an undecodable Basic value or the value sent with an unsupported mechanism is left out of the event.
  - The OAuth token endpoint answers `invalid_grant` for an authorization or device code that does not have the format the server issues, without looking it up.
  - A superseded OAuth refresh token is accepted as a retry of a lost refresh response only within 60 seconds of the rotation; presented later, it is treated as reuse and the grant is revoked.
  - Removing a passkey revokes the account's OAuth grants, as a password change does.
  - Plaintext (`{PLAIN}`, `{CLEAR}` or no scheme), salted SHA (`{SSHA}`, `{SSHA256}`, `{SSHA512}`) and unsalted digest (`{SHA*}`, `{MD5}`) passwords, and the OAuth PKCE challenge, are compared in constant time.
  - Client secrets issued by OAuth dynamic client registration are hashed with the configured `passwordHashAlgorithm` instead of always Argon2id.
  - When an OpenID Connect provider cannot be reached or answers with a server error or 429, logins fail as temporary instead of as invalid credentials.

## [1.2.1] - 2026-11-25

## Fixed
- MTA: in a cluster, an in-memory store error while locking a queued message now retries within seconds instead of parking the message for ten minutes.
- IMAP:
  - IDLE no longer sends unsolicited `FETCH` responses for newly arrived messages, which made Thunderbird and Evolution skip messages announced by `EXISTS` while another command was running.
  - Mailbox names and other strings containing CR or LF are sent as literals, so a shared mailbox name can no longer inject response lines into another user's session (Reported by v380).
- JMAP:
  - `/get` methods list an id requested more than once only once in `list` or `notFound`.
  - `Mailbox/set` refuses two sibling mailboxes with the same name created or renamed in the same request.
  - `Email/set` rejects with `invalidPatch` a keyword or mailbox pointer deeper than one level, and an update that both replaces and patches `keywords` or `mailboxIds`.
- Sieve:
  - JMAP reports invalid scripts as `invalidSieve`, a `require` of an unsupported extension is refused, invalid header names in tests no longer fail compilation, and imap4flags variable names require `variables`.
  - `redirect` keeps an empty envelope sender (`MAIL FROM:<>`), and `reject` sends a failure MDN instead of a DSN; `ereject` still produces a DSN. Mail rules now reject with `ereject` (protocol-level refusal) instead of `reject`.
- Calendar: iMIP invitation and update emails now label UTC and fixed-offset times that have no `TZID` with their time zone.
- Exchange:
  - MAPI: Outlook in cached mode no longer shows an empty body for messages whose HTML part is larger than 32 KiB; properties over 32 KiB are now included in cached-mode downloads and FastTransfer copies.
  - EWS: folders now return the `PR_ENTRYID` and `PR_ATTR_HIDDEN` extended properties when requested, which Apple Mail needs to sync the folder list without crashing.
  - ActiveSync: Find reads its search text as KQL, so iOS Mail server searches such as `from:"name" OR subject:"name"` find messages again.
  - ActiveSync: SendMail, SmartReply and SmartForward accept a raw `message/rfc822` body at every protocol version, so Outlook for iOS and Android can send mail.
  - ActiveSync: refused SendMail, SmartReply and SmartForward requests, and requests refused for their body type or invalid WBXML, are logged as `http.error` (debug) with the command, the ActiveSync status and the reason.
  - ActiveSync: a calendar Add with an empty `Recurrence` element is stored as a single event instead of failing with status 6, so iOS Calendar can create events again.
- Auth: password logins on a domain served by an OpenID Connect directory now fail as invalid credentials (`535 5.7.8` over SMTP) and count toward the authentication auto-ban.
- Security:
  - `x:AppPassword/set` and `x:ApiKey/set` only update or delete credentials of their own type, so an app password or API key can no longer change the account password or remove its TOTP (Reported by v380 and Justin Middler).
  - S/MIME key harvesting limits the nesting of the signed content, so a crafted signed message can no longer crash the server with a stack overflow (Reported by Justin Middler).
  - `Mailbox/set` requires the share right for pointer patches into `shareWith`, so a sharee without `mayShare` can no longer change a mailbox's permissions (Reported by Ajiz Ariyanto).
- Store maintenance: a trace retention longer than the time since 2021-09-22 no longer fails the task with "Invalid id cutoff for global unindex".
- In-memory store: when the configured store is not available (for example Stalwart Keep was unreachable at startup), operations now fail with "not configured" and point to the startup log instead of "Operation not supported by store".

## [1.2.0] - 2026-11-23

Upgrade instructions:

- **Add the new permissions to the default roles.** Mail rules, junk e-mail lists, calendar settings and Exchange need new permissions, which default roles created by an earlier version do not include:
  - User, group and administrator roles: `sysMailRule*`, `sysBlockedSender*`, `sysSafeSender*` and `sysCalendarSettings*`.
  - Administrator role: `sysExchangeGet` and `sysExchangeUpdate`.

  Add these permissions manually using the recovery administrator or restart the server once with the environment variable `STALWART_UPDATE_ROLE_PERMISSIONS=true` to add them, then remove the variable. See [Default roles on upgraded servers](https://stalw.art/docs/auth/authorization/permissions#default-roles-on-upgraded-servers) for details.
- **Upgrade the WebUI to version 2.1.1.**

## Added
- **Microsoft Exchange** protocols for Outlook, Apple Mail, Calendar and Contacts, and ActiveSync devices (disabled by default):
  - Exchange Web Services (EWS): mail, calendar, contacts, tasks, folders, sharing and delegates, free/busy, inbox rules, out of office, reminders, name resolution and distribution lists, streaming and pull notifications; schema versions Exchange 2010 SP2 to Exchange 2016 (`ewsVersion`).
  - MAPI over HTTP (EMSMDB and NSPI) for Outlook for Windows in online and cached mode: incremental change synchronization, offline address book, delegate access, rules and junk e-mail settings, reminders, search folders and read receipts.
  - Exchange ActiveSync 14.1 and 16.1: mail, calendar, contacts, tasks and notes, folder sync, Ping, SendMail, SmartReply, SmartForward, ItemOperations, MeetingResponse, ResolveRecipients, Search, Settings and out of office.
  - Autodiscover (POX, SOAP and JSON v2) for EWS, MAPI over HTTP and ActiveSync.
  - New `x:Exchange` object (`enable`, `ewsVersion`, `maxRequestSize`, `maxDevices`, `maxHeartbeat`, `maxObjectSize`; permissions `sysExchangeGet` and `sysExchangeUpdate`) and a new `exchange` cache size setting.
  - Exchange clients share data with IMAP, JMAP, CalDAV and CardDAV: Exchange-only item properties are kept, categories are shared account-wide, and Outlook and EWS rules are stored as `x:MailRule` rules.
  - Basic and OAuth authentication; NTLM and Kerberos are not supported.
  - New `exchange` Cargo feature (enabled by default) to build without the Exchange protocols.
- **Message Disposition Notifications**:
  - [RFC 8098 - Message Disposition Notification](https://datatracker.ietf.org/doc/html/rfc8098)
  - [RFC 9007 - Handling MDN with JMAP](https://datatracker.ietf.org/doc/html/rfc9007): `MDN/send` and `MDN/parse` methods, capability `urn:ietf:params:jmap:mdn`.
- **Calendar Availability**:
  - Per-account working hours in the new `x:CalendarSettings` object (permissions `sysCalendarSettings*`).
  - Managed in the WebUI, over JMAP or through the CalDAV `calendar-availability` property (RFC 7953), which generates and accepts `VAVAILABILITY`. 
  - Time outside working hours appears as `BUSY-UNAVAILABLE` in iTIP free/busy and as unavailable periods in JMAP `Principal/getAvailability`.
  - New `shareFreeBusy` calendar setting that lets users see each other's free/busy time without an explicit share, within the same tenant or across the whole server when tenants are not used. Applies to CalDAV scheduling, JMAP availability and EWS.
- **Resource accounts** for rooms and equipment:
  - Capacity and location
  - Delegates who manage the resource's calendar
  - Automatic or manual booking of invitations
- **Mail rules**:
  - Server-side rules in the new `x:MailRule` object (permissions `sysMailRule*`), compiled together with the vacation response into one read-only Sieve script named `managed`.
  - Conditions: sender and recipient addresses, addressed to me, subject, body, subject or body, any header, header exists, size, attachments and attachment name or type, importance, sensitivity, message type (meeting, delivery report, read receipt, automatic reply, signed, encrypted), mailing list, recipient address and plus-address, spam score, authenticated sender, received date range and a weekly schedule with an optional time zone.
  - Actions: move, copy, Trash, Junk, not junk, mark as read, keywords, redirect or forward, set importance, reply with a template, reject (authenticated senders only) and discard.
  - Junk e-mail lists: blocked senders, safe senders and safe recipients, plus delegation of meeting requests.
- **FoundationDB** Rust native client: 
  - Native asynchronous Rust client replaces `libfdb_c`. 
  - Supports FoundationDB 7.1 to 8.0 and TLS, needs no client library installed on the host. Included in the standard build and Docker image. 
  - Compared with the previous `libfdb_c` client: 4.5x to 6.9x the throughput on point reads at 256 concurrent clients and 2.1x on key scans, 5x to 7x lower median latency, about 3x lower p99 latency at equal load, and roughly half the client CPU and a quarter of the client memory per point read.
  - The `libfdb_c` backend remains available with the `foundationdb-c` feature.

## Changed
- FoundationDB: the separate `stalwart-foundationdb` build, its Docker image and the `install.sh --fdb` option are removed; the standard `stalwart` binary connects to FoundationDB.
- OAuth: dynamically registered clients may use the device authorization grant and request the full access scope; they remain unverified and always require the user's consent.
- MTA: every message stored in a local mailbox gets a `Return-Path` header from the envelope sender, whatever port or protocol it was submitted on.
- Sieve: 
  - Vacation response is no longer replied to messages classified as spam, and the untrusted interpreter enforces `maxReceivedHeaders` itself.
  - `:zone` also accepts IANA time zone names (non-standard extension), evaluated with daylight saving time at run time.
- Spam filter: IMAP `APPEND` trains the classifier only on `$Junk`/`$NotJunk` or an upload to Junk, like JMAP `Email/import`, so migrations no longer flood it with ham.
- DKIM2: updated to [draft-ietf-dkim-dkim2-spec-09](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09) and [draft-ietf-dkim-dkim2-dns-03](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03) (`mail-auth` 0.16).

## Fixed
- OAuth: successful bearer authentication now emits `auth.success`.
- MySQL: a counter update whose result is exactly zero (such as a queue quota counter that had drifted to -1) no longer fails with "LAST_INSERT_ID() did not return a value", which blocked all incoming mail.
- SPF: unknown modifiers containing `/` no longer cause a permerror.
- DNS: cached TXT lookups used for one purpose no longer make a domain's DMARC policy, DKIM keys or DKIM2 Domain Policy Record look missing.
- MTA:
  - RCPT TO for an empty mailing list no longer fails at DATA with 503.
  - Expanding large mailing lists no longer takes quadratic time.
  - Stricter validation of ENVID, ORCPT, AUTH during a transaction and repeated EHLO.
  - SMTP, IMAP, POP3 and ManageSieve writes time out when the client stops reading.
  - The Delivery Test now handles TLS and DANE like real deliveries.
  - `RCPT TO:<Postmaster>` without a domain is accepted (RFC 5321 4.5.1).
- IMAP:
  - Messages arriving during a command are announced before its tagged reply, so clients no longer skip them.
  - `STATUS` notifications during `IDLE` include `HIGHESTMODSEQ`, so Apple Mail syncs changes right away.
  - A failed `SELECT` or `EXAMINE` closes the previously selected mailbox, so a following `CLOSE` or `EXPUNGE` no longer affects it (Reported by Hebin Lv (吕贺彬), Beijing University of Posts and Telecommunications).
  - Limits on FETCH items, SEARCH criteria, sequence sets, flags and header field names per command.
  - Concurrent creates and renames of the same mailbox name no longer leave duplicates.
- JMAP:
  - Draft saves, copies and imports no longer trigger new-mail pushes.
  - `EmailSubmission` no longer drops recipients on non-public TLDs such as `.internal`.
  - `Email/query` text searches containing symbol-only words no longer return nothing.
  - `ContactCard/parse` returns every vCard in a blob.
  - `ContactCard/set` generates a `uid` when the client omits it.
  - Unknown capabilities are answered with `unknownCapability`, and WebSocket `RequestError` frames carry the `requestId`.
  - `SieveScript/set` activation reports state changes correctly and uses the `sieveIsActive` error.
  - Oversized WebSocket messages are refused while reading.
  - `Identity/set` and `EmailSubmission/set` return `oldState`/`newState` and honour `ifInState`.
  - Invalid JSON bodies are answered with `notJSON`, and empty `createdIds` is echoed.
  - Push subscriptions whose endpoint answers 404 or 410 are destroyed.
- Sieve:
  - `vacation`, `enclose` and `notify` strip CR/LF from header values taken from the message or script.
  - `enclose` and redirect loops stop at the hop limit.
  - `:addrbook:default` and named address books work in `:list` tests.
  - `redirect` copies to local accounts keep the spam verdict computed at DATA, so spam is filed in the target's Junk.
- Calendar:
  - Meeting updates and acceptances refresh the Microsoft busy status.
  - Truncating a recurring series to a past end date notifies attendees.
  - Destroying an account removes its pending alarms.
  - Limits on generated time zone definitions and iMIP parts per message.
  - `CalendarEvent/set` rejects non-IANA time zone names instead of storing a floating event.
  - Invitation and alarm e-mails keep the line breaks of the event description.
  - CalDAV follows the default calendar set through JMAP.
- Calendar scheduling:
  - New exceptions to recurring events reach attendees who already replied.
  - Attendees with `RSVP=FALSE` receive invitations, updates and cancellations.
- Contacts: online services with a user name and no URI are no longer lost.
- DKIM: automatic key rotation keeps the settings of the replaced key.
- ACME: editing the contacts of an existing provider no longer fails with "Invalid email address".
- OAuth:
  - The device authorization verification page is reachable in bootstrap and recovery mode.
  - In a cluster, access tokens are accepted immediately on all nodes.
- Directories:
  - An unavailable directory no longer blocks settings reloads.
  - Accounts and groups created from external directories respect tenant quotas.
- Security:
  - Auto-ban and rate limits apply per IPv6 /64, and blocked networks added at runtime are enforced without a reload.
  - Failed logins tripping only the per-login counter ban just the source address.
  - Role managers can no longer grant themselves permissions through parent roles.
  - Open IMAP, POP3, ManageSieve, WebSocket and EventSource sessions end when the account's permissions or password change.
  - Push delivery reads at most 1 KiB of an endpoint's error response.
- Spam filter: cluster nodes load the updated classifier model after training on another node.
- Cluster: nodes that miss coordinator events reload their state instead of keeping stale settings until a restart.
- HTTP: stalled connections are closed after 60 seconds, POST /jmap buffering is limited, cross-site requests no longer trigger scan bans, and EventSource streams end on token revocation.
- Search index:
  - Destroying an account during indexing no longer leaves index entries behind.
  - Busy accounts no longer hold an indexing slot indefinitely.
  - `x:IndexQueueStatus/query` accepts a numeric `partition`.
- Storage:
  - PostgreSQL: requests on idle pooled connections and pool waits are bounded by `responseTimeout`.
  - Elasticsearch: searches return more than 10,000 matches and rejected bulk documents are reported.
- Archiving: restoring items of a deleted account is refused.
- Log viewer: only files written by the log tracer are read.
- Recovery and bootstrap mode: new `STALWART_RECOVERY_MODE_BIND` environment variable sets the setup listener address, and an invalid bind address stops startup.

## [1.1.1] - 2026-11-16

## Added

## Changed
- Masked email addresses are now part of the open source edition and no longer require an Enterprise license.
- DNS: the Netcup provider now uses netcup's key-only REST API, which manages CloudDNS domains only; existing Netcup entries need the CloudDNS API key in the new `apiKey` field after upgrading.

## Fixed
- MTA:
  - A queued message is now visible to and managed by only the sender's tenant (or, for mail from outside, the recipients' tenant when all of them belong to one tenant), instead of by every tenant with a recipient of the message.
  - Masked addresses are now accepted on domains with a custom sub-addressing rule; they were refused with "Mailbox does not exist".
  - Milter: a milter that accepts a message before end-of-body no longer gets the rest of it, which libmilter ignores, so the session no longer waits for `milter.timeout`; a milter that sets `SMFIP_NOBODY` now receives end-of-body.
- JMAP:
  - On a new account, `Mailbox/changes` from the state of the first `Mailbox/get` no longer lists the system mailboxes as created.
  - `Principal/query` `text` and `name` filters now match a full address and whole words of the name and description; `name` was an exact address match and `text` never matched an address.
  - The `ClassifySpam` and `TroubleshootDmarc` actions accept `mailFrom: null` for the null reverse-path (`MAIL FROM:<>`), and the `ClassifySpam` `mailFromParameters` value `bit8Mime` is spelled correctly and no longer swapped with `binaryMime`.
- IMAP:
  - Every token of a request, including empty quoted strings, now counts toward the request size limit at its in-memory size; floods of `""` before login or of `(` after it could exhaust server memory (Reported by Jan Kahmen (turingpoint)).
  - FETCH, SEARCH, STORE, THREAD, UIDBATCHES, COPY and MOVE now send `EXISTS` for messages delivered since the last update before their responses refer to them (RFC 9051 §5.2); clients could record the new UID without the message and skip it for good.
- Email:
  - An incoming or appended message is no longer dropped as a duplicate when the only stored message with the same `Message-ID` in the target mailbox is a draft.
- Sieve:
  - `envelope "to"` now holds the address from `RCPT TO`, including its `+detail`, when sub-addressing rewrote the recipient, so `envelope :detail "to"` matches (RFC 5228 §5.4, RFC 5233). This also applies to messages a script redirects to a sub-address, which previously could loop.
  - A redirect, vacation reply or notification that cannot be queued is now logged as `sieve.unexpected-error` with its recipients; it was dropped without a trace.
- Storage:
  - S3: requests that fail with a transport error, such as a timeout, are now retried up to `maxRetries`; writes were never retried and reads only once.
- Encryption at rest:
  - S/MIME-encrypted messages now use `Content-Disposition: inline` for the `smime.p7m` part, so iOS Mail shows the decrypted text as the message preview.
- Calendar:
  - An iTIP REPLY no longer overwrites the organizer's RSVP request for the replying attendee, and a reply carrying `RSVP=FALSE` no longer stops later updates such as a cancellation from reaching that attendee.
  - A meeting invitation forwarded by a local attendee from an authenticated session is now added to the recipient's calendar as an uninvited copy (recipient added as `NEEDS-ACTION`, organizer unchanged, no reply sent) instead of being rejected; forwards from outside or unauthenticated senders are still rejected.
  - A recurring event whose `DTSTART` does not match its `RRULE` now has `DTSTART` as its first instance, counted toward `COUNT`, instead of starting at the first date the rule generates.
  - An event with more than one `RRULE` now uses the first one everywhere (expansion, JMAP `recurrenceRule` and invitations) and keeps the others unchanged; previously expansion used the last one and JMAP dropped the first.
  - A JMAP event location whose `description`, `locationTypes` or `links` are `null` is now exported as a plain `LOCATION` instead of a `VLOCATION` without one, so invitations show the location again.
  - JMAP-written events no longer get a `TZID` on a `DATE` value or a `VALUE=DATE` on a timed start: all-day events with a stray `TZID` stay all-day without it, and a date start with a timed duration is written as a date-time.
- WebDAV:
  - Files downloaded from `/dav/file/` are served with `X-Content-Type-Options: nosniff` and a sandboxing `Content-Security-Policy`, so an uploaded HTML file can no longer run scripts on the server's origin when another user opens it.
  - Concurrent `PUT` requests that create the same new file, contact or event no longer all succeed: one creates it and the others get `412 Precondition Failed` with `If-None-Match: *`, or overwrite it without that header.
- Authorization:
  - Changing a tenant's permissions or roles now applies at once to the tenant's accounts, including logins with a cached session on every cluster node; previously it took effect only after `InvalidateCaches` or a change to the account itself.
- Telemetry:
  - The log viewer shows the details of entries written by a log tracer with `multiline` enabled and searches them, instead of showing an empty details column.
  - Metrics history now starts within 5 minutes when an Enterprise license is activated or restored without a restart; previously the dashboard history stayed empty until the server restarted.

## [1.1.0] - 2026-11-09

**Add the passkey permissions to the default roles.** Passkey management needs the new `sysPasskey*` permissions, which default roles created by an earlier version do not include. Add these permissions manually using the recovery administrator or restart the server once with the environment variable `STALWART_UPDATE_ROLE_PERMISSIONS=true` to add them, then remove the variable. See [Default roles on upgraded servers](https://stalw.art/docs/auth/authorization/permissions#default-roles-on-upgraded-servers) for details.

## Added
- **Passkeys** (WebAuthn) for accounts in the internal directory:
  - Passwordless sign-in on the built-in login page, for the authorization code and device flows, with a "Sign in with a passkey" button and browser autofill. Passkeys are not a second factor: signing in with a passkey does not ask for the TOTP code.
  - `Passkey` objects (`x:Passkey`) to register, list, rename and delete passkeys, with the new `x:Passkey/registrationOptions` method. Registering a passkey requires the current password, and the TOTP code when one is set. Passkeys are listed in the WebUI under Account > Credentials.
  - ES256, Ed25519 and RS256 keys, with attestation `none` or self-attested `packed`.
  - `maxPasskeys` limit per account (default 10) in the `Authentication` settings, and as a per-account quota.
  - The relying party ID is the host of the public URL, so the WebUI must run on that host or one of its subdomains.
- [Stalwart Keep](https://github.com/stalwartlabs/keep) as an in-memory store, lookup store, cluster coordinator and cache swap store (`keep` feature).

## Fixed
- MTA:
  - The reply after the message data is now read with `dataTimeout` instead of `rcptToTimeout`.
  - Shutdown now drains outbound deliveries in progress (up to 8 seconds) and releases their queue locks, so a restart no longer causes duplicate deliveries or a 10 minute delay in clusters.
  - A queue update that fails after a successful delivery (for example during a database failover) is now retried while the queue lock is held, instead of the message being delivered again.
  - In clusters, a node that takes over a queued message now reads it at the latest committed version (FoundationDB) or from the primary (SQL read replicas), so a message another node has just delivered is not delivered again and its queue quota is not released twice.
  - Milter header edits follow libmilter: `SMFIR_ADDHEADER` appends, `SMFIR_INSHEADER` inserts at its position in the whole header list, folded values are written with CRLF, and values that are not UTF-8 are accepted (also MTA hook header edits).
- JMAP:
  - `PushSubscription/get` now returns the `verificationCode` of verified subscriptions instead of always returning `null`.
  - `FileNode/set` rejects a Directory `role` that another Directory in the account already has (draft-ietf-jmap-filenode-20), and `FileNode/copy` no longer copies `role`.
  - `Email/set` body parts with a raw `header:Content-Type` (or `Content-Disposition`) no longer get a second, generated header field; giving the same header field both raw and through a body part property (`type`, `disposition`, `cid`, ...) is rejected with `invalidProperties`.
- Calendar: an RSVP (JMAP or CalDAV) on an invitation that was stored without scheduling now sends the iTIP REPLY to the organizer.
- DKIM: a signature whose DNS record cannot be built (such as a DKIM2 ML-DSA-44 key created before v1.0.2) no longer stops publishing, rotation and deletion of the domain's other DKIM signatures.
- ACME: Domain `subjectAlternativeNames` are validated on save; a name containing a dot that is outside the domain and its aliases and has no public suffix (such as `webmail.test`) is rejected instead of failing every renewal.
- Storage:
  - MySQL/MariaDB: connections no longer switch to the local Unix socket reported by the server (`@@socket`), which could reach a different local server than the configured host.
  - SQLite: a `path` that is a directory now stores the database there as `stalwart.db` (the setup wizard carried the RocksDB directory over), and the field is described as a database file.
  - PostgreSQL: the wait for server replies is bounded by the new `responseTimeout` setting (default 2m) and the login handshake by `connectTimeout`; `/healthz/ready` returns 503 while the data store is not answering.
- Bootstrap: New installations set up with an external directory (LDAP, SQL, OIDC) now get the default roles, so directory users can log in.
- Cluster: Notifications over Redis/Valkey: subscribing is bounded by `connectTimeout` and idle subscriptions are pinged every 15 seconds, so a dead or unresponsive server is detected and the subscription is re-established.
- Network: Listeners on a wildcard address (`0.0.0.0` or `::`) now start when the kernel binds them to a specific address, such as in FreeBSD jails without VNET.
- Enterprise: 
  - After a lapsed license is renewed, the metrics and tracing stores and the data store read replicas are restored without a restart.
  - Queued messages and their contents are now scoped to the tenant that owns them.
  - ACME renewal rejects certificates naming identifiers that were not ordered, and tenant domains can only request certificate names within the domain or its aliases (an existing tenant domain with other names stops renewing until they are removed).
  - Successful Enterprise license renewals are now logged, with the new key's account limit and validity period.

## [1.0.3] - 2026-11-04

**Third-party apps (not the WebUI) need the new Stalwart OAuth scopes.** Apps signing in through Stalwart or an external OpenID Connect provider could not manage app passwords, API keys or account settings. This access is now granted by the scopes `urn:stalwart:oauth:scope:security`, `urn:stalwart:oauth:scope:settings` and `urn:stalwart:oauth:scope:full`:
- Apps registered in Stalwart: add the scopes the app needs to its OAuthClient `scopes` (only a superuser can allow `full`), and have the app request them.
- Apps signing in through an external OpenID Connect provider: create the scopes in the provider and assign them to the apps that need them.
- WebUI: no action needed.

**Add the new permissions to the default roles (not a breaking change).** This release adds new permissions, and default roles are created only on the first start of a new installation, so on an upgraded server they are missing and the features they control stay unavailable. Restart the server once with the environment variable `STALWART_UPDATE_ROLE_PERMISSIONS=true` to add them, then remove the variable. See [Default roles on upgraded servers](https://stalw.art/docs/auth/authorization/permissions#default-roles-on-upgraded-servers) for details.

## Added
- Blob storage:
  - Blob encryption at rest. Blobs can be encrypted by the server with symmetric keys (AES-256-GCM or ChaCha20-Poly1305) defined as `SymmetricKey` objects.
  - Zstandard compression for blobs (`zstd` in `compressionAlgorithm`).
  - `BlobRecode` task, which rewrites stored blobs with a chosen compression and encryption.
- `STALWART_UPDATE_ROLE_PERMISSIONS` environment variable. When set to `true` (or `1`), startup adds to each default role every permission introduced after v1.0.0 that a new install would give that role and that the role is missing.
- OAuth: Stalwart scopes `urn:stalwart:oauth:scope:security`, `urn:stalwart:oauth:scope:settings` and `urn:stalwart:oauth:scope:full`, so clients signing in through Stalwart or an external OpenID Connect provider can manage app passwords, API keys and account settings.

## Fixed
- JMAP:
  - `/copy` methods called with the same `accountId` and `fromAccountId` return a clear error message.
  - `PushSubscription` objects created with an empty `types` list no longer receive `StateChange` notifications, and `EmailPush` notifications are delivered regardless of `types`.
- IMAP `SEARCH` accepts up to 32 levels of nested filters, so free-text searches from Apple Mail no longer fail with `Too many nested filters`.
- OIDC: Bearer tokens are routed to the OpenID Connect directory whose issuer matches before the domain in their claims is tried, so a claim naming a domain the server does not host no longer sends the token to the default directory.
- Security: Editing a default role, or a role nested in one, now invalidates the cached access tokens of accounts and groups that use the default role sets.

## [1.0.2] - 2026-11-02

**Encryption at rest must be re-enabled after upgrading.** The algorithm is now chosen from each user's key, so the per-account cipher choice of earlier versions (AES-128, AES-256, AES-256-GCM, ChaCha20-Poly1305) no longer exists, and accounts that had encryption at rest enabled are set to `Disabled` on upgrade. Until a user (or an administrator) selects their public key again under the account's encryption settings, new messages for that account are stored unencrypted. Registered public keys and messages already encrypted are not affected. The server-wide settings also moved: `Email.encryptAtRest` is replaced by `atRestEnable` in the new `Encryption` settings (enabled by default, so servers that had disabled it must disable it again), and `Email.encryptOnAppend` by the per-account `encryptOnAppend` setting. See the [encryption at rest documentation](https://stalw.art/docs/encryption/at-rest) for details.

**Administrators of upgraded servers must be granted the new permissions.** Default roles are created only when a server is first installed, so on servers upgraded from an earlier version the System Administrator role does not include the permissions added in this release, and the Encryption, External Public Keys and S/MIME Trust Anchors sections stay hidden. Find the role id with `x:Role/get` (it is the id in `defaultAdminRoleIds`, returned by `x:Authentication/get` with `"ids": ["singleton"]`, that is not the User role), then grant the permissions with:

```bash
curl -u admin:PASSWORD -H 'Content-Type: application/json' https://mail.example.org/jmap/ -d '{
  "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
  "methodCalls": [["x:Role/set", {"update": {"ROLE_ID": {
    "enabledPermissions/sysEncryptionGet": true,
    "enabledPermissions/sysEncryptionUpdate": true,
    "enabledPermissions/sysExternalPublicKeyGet": true,
    "enabledPermissions/sysExternalPublicKeyCreate": true,
    "enabledPermissions/sysExternalPublicKeyUpdate": true,
    "enabledPermissions/sysExternalPublicKeyDestroy": true,
    "enabledPermissions/sysExternalPublicKeyQuery": true,
    "enabledPermissions/sysSmimeTrustAnchorGet": true,
    "enabledPermissions/sysSmimeTrustAnchorCreate": true,
    "enabledPermissions/sysSmimeTrustAnchorUpdate": true,
    "enabledPermissions/sysSmimeTrustAnchorDestroy": true,
    "enabledPermissions/sysSmimeTrustAnchorQuery": true,
    "enabledPermissions/taskExternalPublicKeyMaintenance": true
  }}}, "0"]]
}'
```

## Added
- Encryption:
  - OpenPGP ([RFC 9580](https://www.rfc-editor.org/rfc/rfc9580)): v4 and v6 keys; RSA (2048 to 8192 bits), ECDH on NIST P-256, P-384 and P-521, legacy Curve25519, X25519 and X448 encryption keys; SEIPD v1 and SEIPD v2 with AES-OCB or AES-GCM, selected from the key's features and preferences.
  - Post-quantum OpenPGP ([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)): ML-KEM-768+X25519 and ML-KEM-1024+X448 keys, with AES-256.
  - S/MIME ([RFC 8551](https://www.rfc-editor.org/rfc/rfc8551)): RSA with PKCS #1 v1.5 or RSA-OAEP, ECDH on NIST P-256, P-384 and P-521, X25519 and X448 ([RFC 8418](https://www.rfc-editor.org/rfc/rfc8418)) and post-quantum ML-KEM-512, ML-KEM-768 and ML-KEM-1024 ([RFC 9936](https://www.rfc-editor.org/rfc/rfc9936)) certificates; CMS EnvelopedData with AES-256-CBC and AuthEnvelopedData with AES-256-GCM ([RFC 5083](https://www.rfc-editor.org/rfc/rfc5083)).
  - Header protection ([RFC 9788](https://www.rfc-editor.org/rfc/rfc9788)) for encrypted messages, including Subject hiding and legacy display for messages sent through the gateway.
  - Public keys: per-key `authenticatedEncryption` (AES-GCM with RSA-OAEP) and `strictKeyWrapEncoding` (RFC 5753 encoding instead of the Outlook-compatible one) switches, and server-computed `keyType`, `fingerprints`, `capabilities` and `warnings` (expiring soon, weak RSA, address mismatch, post-quantum only, no known decryptor, unusable).
  - Encryption gateway: encrypts outgoing messages for remote recipients with their OpenPGP keys or S/MIME certificates, with a per-recipient `gatewayOutbound` policy (`disable`, `opportunistic` or `required`), a minimum key trust level, a separate encrypted copy per recipient with its own DKIM and DKIM2 signatures, and `5.7.5` bounces when encryption is required but not possible.
  - External public keys: superuser-managed keys of remote recipients, entered manually or kept up to date from Web Key Directory (WKD), keys.openpgp.org (VKS), HKP keyservers or DNSSEC-validated OPENPGPKEY ([RFC 7929](https://www.rfc-editor.org/rfc/rfc7929)) and SMIMEA ([RFC 8162](https://www.rfc-editor.org/rfc/rfc8162)) records, with trust levels, pinning, approval of key changes, blocked keys and revocation handling. No lookups are made for unknown recipients.
  - Key harvesting: S/MIME certificates (with their advertised capabilities) and Autocrypt keys are learned from DMARC-authenticated incoming mail, controlled by the `harvestKeys` expression.
  - S/MIME certificate trust: bundled Mozilla email root certificates, custom trust anchors (`SmimeTrustAnchor`), intermediate certificate retrieval through Authority Information Access and daily certificate revocation list checks.
  - New `encryption.*` telemetry events and metrics, including the `encryption.key-lookup-time` histogram.
- DKIM2:
  - DSNs are signed with a domain that matches a recipient in the `rt=` of the reported message, as required by spec-08 section 16.2. When no hosted domain matches, the DSN is signed with DKIM only.
  - DSNs about forwarded messages are propagated to the previous hop in the DKIM2 chain, with the forwarding destination removed and the returned headers restored to how the message arrived (spec-08 section 16.3). This applies to inbound DKIM2 DSNs and to DSNs generated for messages Stalwart forwarded, such as failed Sieve redirects.
  - New `dkim2.dsn-not-aligned` and `dkim2.dsn-propagated` telemetry events.
- OAuth: `Application` objects have an `oauthScopes` list of extra scopes that the WebUI requests at sign-in, for external identity providers that release a claim only with a scope of its own.
- OIDC directories: superuser-only `trustedProvider` setting lets a tenant-owned directory reach an identity provider on a private network.

## Changed
- DKIM2: The post-quantum composite `ML-DSA-44` and `Ed25519` algorithm with `SHA-512` is replaced by pure `ML-DSA-44` (as per [draft-ietf-dkim-dkim2-spec-08](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-08)).
- vCard and iCalendar: `QUOTED-PRINTABLE` values without a `CHARSET` parameter are decoded as UTF-8 when valid, otherwise as Windows-1252, instead of ISO-8859-1.

## Fixed
- DKIM: Relaxed body canonicalization ignores whitespace-only lines at the end of the body (RFC 6376, section 3.4.4), which produced a `bh=` that other implementations rejected.
- iTIP: A full `REQUEST` with an older `SEQUENCE` no longer removes a newer override from the attendee's copy (RFC 5546, section 2.1.5).
- Applications: A cached application bundle that failed the manifest check (such as the WebUI 1.x bundle left by v0.16 in a shared blob store) was never replaced, so `/admin` and `/account` returned 404; it is now downloaded again.
- HTTP: Error responses sent before the request body is read (such as a `401`) include `Connection: close`, instead of the connection being closed without notice.
- HTTP: A response with an invalid header value, such as a JMAP download whose `accept` parameter contains a line break, returns `500` instead of aborting the connection.
- IMAP
  - `RENAME` refuses to move a mailbox into its own subtree (such as `A` to `A/B/C`) with `NO [CANNOT]`, instead of creating a parent loop.
  - Single-level mailbox names are checked against `maxMailboxNameLength`, which only applied to names containing `/`.
  - Client quirks are detected from the `ID` command, and `UIDONLY` is not enabled for Microsoft's sync service (`Microsoft Office 365`), which left the new Outlook without folders or mail.
- Mailboxes: IMAP, JMAP and Sieve `fileinto` accept names of up to `maxMailboxNameLength` octets (RFC 8621, section 1.6.1); JMAP `Mailbox/set` rejected names of exactly that length.
- JMAP
  - Messages added with IMAP `APPEND`/`MULTIAPPEND` or `Email/import` send an `EmailPush` with their id, so push subscribers no longer get an empty notification.
  - `Email/queryChanges` with `collapseThreads` reports the previous representative of a thread as removed when a newer email joins the thread, and adds it back when that email is destroyed.
  - `Email/set` places inline attachments that have a `cid` (image, audio or video, disposition not `attachment`) in `multipart/related` with the HTML body instead of `multipart/mixed`, so clients display them in the message body and `Email/get` returns them in `attachments`.
  - `Email/get`, `Email/set`, `Email/copy` and `SearchSnippet/get` return `notFound` for an Email id destroyed by a thread merge instead of resolving it with the stale `threadId`.
  - The upload endpoint rejects uploads to accounts the caller is not a member of and to account ids that do not exist, as `Blob/upload` already did.
- OAuth: Scope values the server does not know, such as the OpenID Connect `email` and `profile` scopes, are ignored at the authorization endpoint instead of failing with `invalid_scope` (OpenID Connect Core, section 3.1.2.1).
- OAuth: App passwords and API keys are refused at interactive sign-in (WebUI login and device code approval), which issued a session with the account's full permissions and skipped two-factor authentication.
- Milter
  - `SMFIC_BODY` carries only the message body instead of the whole message, so milters no longer receive the headers twice.
  - Header names and values that are not valid UTF-8 are sent to the milter as raw bytes instead of empty strings.
- Search indexing
  - An email whose blob is missing is logged and skipped instead of failing its whole index partition and being retried forever.
  - Tracing spans queued for indexing are discarded when no tracing store is configured (for example after the enterprise license expires) instead of failing with `store.not-configured` forever.
- Calendar: events whose owner participant has no calendar address are treated as owned when checking the `mayWriteOwn` right.
- vCard: yearless `--MM-DD` dates keep their day when uploaded, and month-only dates are written zero-padded (`--03`).
- Spam filter: `MIXED_CHARSET` only compares the scripts of letters, so single-script text containing characters such as U+202F no longer triggers it.
- Telemetry: Outbound HTTP errors log their cause, such as a refused non-public address, instead of only `error sending request`.
- Accounts: `DestroyAccount` removes the account's spam training samples, whose message bodies otherwise stayed in the blob store for up to `holdSamplesFor`.

## [1.0.1] - 2026-10-28

## Added
- Telemetry
  - New OpenTelemetry (OTLP over HTTP and gRPC) and Prometheus exporters replace the `opentelemetry` and `prometheus` crates, with 4x to 14x faster encoding.
  - Metric names follow the OpenTelemetry and Prometheus conventions (`stalwart.*` in OTLP, `stalwart_*` with unit and `_total` suffixes in Prometheus); dashboards and alerts must be updated.
  - OpenMetrics output, plus `serviceName`, `serviceNamespace` and `resourceAttributes` settings replacing the `OTEL_*` environment variables.
  - gRPC exporters support TLS options, authentication and custom headers; histogram buckets and counters are fixed (cumulative, inclusive, 64-bit).

## Changed
- Encryption at rest: JMAP messages stored with the `$draft` keyword are no longer encrypted on append, so they are submitted as written by the client. The Sent copy of messages submitted over JMAP is stored unencrypted.
- OAuth: The consent screen is shown after sign-in and is skipped while the client is listed under the account's connected applications with the requested scopes. `prompt=consent` always shows it. All cluster nodes must be upgraded before relying on the new sign-in flow.
- Registry: Listing connected applications, public keys, masked addresses and archived items returns only the requested account's objects, also for administrators. Administrators reach other accounts through the account id or an explicit `accountId` filter.

## Fixed
- ACME: DNS-01 challenges for a subdomain are written to the registrable domain's zone instead of the domain's own zone when no zone origin is configured.
- iTIP
  - Invitation emails for all-day events show the start as `00:00` with a time zone instead of the date only.
  - Attendee replies are rejected when the client drops or changes the organizer's `PRIORITY`, for example when accepting an invitation from BusyCal.
- JMAP
  - `Mailbox/set` returns only the id of created mailboxes instead of also the server-set and defaulted properties (RFC 8620, section 5.3).
  - `AddressBook/set`, `ContactCard/set` and `Identity/set` return only the id of created objects, and `Calendar/set` and `CalendarEvent/set` omit some defaulted properties (RFC 8620, section 5.3).
- Registry
  - `config.json` is created with the process umask (usually `0644`), so the data store credentials are readable by other local users.
  - Listing archived items with an `accountId` filter fails with `unsupportedFilter` for users without the `impersonate` permission instead of ignoring the filter like the other account-owned objects.
- RocksDB:
  - Updated to 11.8.1 with the upstream fix for spurious compare-and-swap failures in the write group leader ([facebook/rocksdb#15415](https://github.com/facebook/rocksdb/pull/15415)).
  - `aarch64` release builds crash with `SIGSEGV` under concurrent writes (C and C++ dependencies are now compiled with outline atomics).
- Spam filter: `FORGED_RCVD_TRAIL` is added for every `Received` header whose reverse DNS name ends with a dot, such as those written by Gmail.
- WebUI
  - Saving objects that use schema defaults fails with "Invalid value for object property", for example when enabling the AI classifier.
  - Object pickers on tenant-scoped objects (for example the ACME provider of a tenant domain) list objects from other tenants, and saving one fails with a generic "references another item that does not exist" error instead of saying the object belongs to another tenant.
- Multi-tenancy: Tenant administrators given the `impersonate` permission can reach accounts of other tenants. The permission is now never granted to tenant members and cannot be added to a tenant's permissions.
- Installer: The systemd unit written by `install.sh` uses `Type=simple` instead of `Type=notify`.

## [1.0.0] - 2026-10-26

This version includes **multiple breaking changes** and a new database layout, so existing v0.16.x deployments cannot be upgraded in place. Please read the [migration documentation](https://stalw.art/docs/migration/upgrade-0-16/) for more information on how to migrate from v0.16.x.

## Added
- Full-text search:
  - Text extraction and indexing of PDF, Microsoft Office (`docx`, `xlsx`, `pptx`), OpenDocument (`odt`, `ods`, `odp`), EPUB and RTF documents found in attachments and files.
  - Full-text search of file storage contents.
  - Index queue with per-partition status, concurrency control, retries and index rebuilds.
- Metadata:
  - JMAP Object Metadata ([draft-ietf-jmap-metadata-04](https://datatracker.ietf.org/doc/html/draft-ietf-jmap-metadata-04)) for e-mails, mailboxes, Sieve scripts, calendars, events, address books, contacts and files.
  - IMAP `METADATA` extension ([RFC 5464](https://www.rfc-editor.org/rfc/rfc5464.html)).
- DKIM2:
  - Post-quantum composite signatures using `ML-DSA-44` and `Ed25519` with `SHA-512`.
  - Configurable `Message-Instance` hash algorithms (`SHA-256` and `SHA-512`).
- OAuth and OIDC:
  - OAuth Client ID Metadata Documents ([draft-ietf-oauth-client-id-metadata-document-02](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-02)).
  - OAuth scopes (`mail`, `contacts`, `calendars` and `files`) per client and grant.
  - Connected applications: users can list and revoke the applications authorized to access their account.
  - First-party clients, post-logout redirect URIs and per-client grant types.
  - External OIDC directories: audience matching, opaque token validation via UserInfo or token introspection and a policy for unscoped tokens.
- Caching:
  - Redesigned cache subsystem with a dedicated tier for large accounts.
  - Cache snapshots can be swapped to local disk, Redis or the blob store.
- Built-in local in-memory store for single-node deployments.
- Azure Blob Storage authentication using shared keys, SAS tokens, client secrets, managed identities or workload identities.
- Secondary LDAP servers for failover.
- SSRF protection for outbound HTTP requests (webhooks, OIDC discovery, AI and DNS providers).
- Configurable client IP source (`X-Forwarded-For` or `Forwarded`) and number of trusted proxy hops.
- Memory budget for buffered data.
- Configurable limits for e-mail headers, keywords and mailboxes per message, calendars, address books and spam filter text processing.
- TLS options for Kafka and NATS cluster coordinators.
- Automatic cleanup of per-user data after a share is revoked.
- AI (*Enterprise*):
  - AI models from multiple providers: OpenAI-compatible endpoints (OpenAI, Azure, vLLM, llama.cpp), Anthropic, Google Gemini and Ollama, with per-model rate limits, concurrency caps, timeouts and reasoning levels.
  - AI spam classifier with structured verdicts, model tiers with escalation, training from AI verdicts and optional web search.

## Changed
- New database layout: the key layout was redesigned and the database schema version is now tied to the edition (AGPL-only or AGPL/SEL). Data must be migrated from v0.16.x using the migration tool.
- Settings schema: multiple objects, fields and enumeration values were renamed, restructured (AI models, OIDC directories, Azure Blob Storage, HTTP forwarded headers) or removed, and internal identifiers were renumbered. See [SCHEMA_CHANGES.md](https://github.com/stalwartlabs/stalwart-migrate/blob/main/SCHEMA_CHANGES.md) for the full list.
- Telemetry: New events and metrics were added and event identifiers were renumbered. See [SCHEMA_CHANGES.md](https://github.com/stalwartlabs/stalwart-migrate/blob/main/SCHEMA_CHANGES.md).
- OAuth: The [OAuth Profile for Open Public Clients](https://datatracker.ietf.org/doc/draft-ietf-mailmaint-oauth-public/) is now fully enforced. If you use an external OIDC provider, make sure it conforms to the draft; otherwise mail clients such as Apple Mail will stop working with it as they adopt the profile. Ask your provider to add support, or, at your own risk, relax the corresponding security checks.
- Updated IETF drafts:
  - DKIM2 to [draft-ietf-dkim-dkim2-spec-07](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-07).
  - JMAP for Calendars to [draft-ietf-jmap-calendars-33](https://datatracker.ietf.org/doc/html/draft-ietf-jmap-calendars-33).
  - JMAP for File Storage to [draft-ietf-jmap-filenode-18](https://datatracker.ietf.org/doc/html/draft-ietf-jmap-filenode-18).
  - JSCalendar to [draft-ietf-calext-jscalendarbis-22](https://datatracker.ietf.org/doc/html/draft-ietf-calext-jscalendarbis-22) and [draft-ietf-calext-jscalendar-icalendar-28](https://datatracker.ietf.org/doc/html/draft-ietf-calext-jscalendar-icalendar-28).
  - iCalendar tasks to [draft-ietf-calext-ical-tasks-17](https://datatracker.ietf.org/doc/html/draft-ietf-calext-ical-tasks-17).
  - IMAP object identifiers to [draft-ietf-mailmaint-imap-objectid-bis-08](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-imap-objectid-bis-08).
- Performance improvements in storage backends, expression evaluation, IMAP parsing, spam filter tokenization and search.
- Development: Test suites (unit, integration, conformance and stress) are now kept in a private repository, and new features are developed privately before release. The source code of every release remains public under the AGPL-3.0. [Learn why](https://stalw.art/blog/protecting-stalwart/)

## Fixed
- Multiple bug and security fixes.

## [0.16.27] - 2026-10-18

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed

## Fixed
- IMAP:
  - `APPEND` and `COPY`/`MOVE` into another account's mailbox do not change the JMAP `EmailDelivery` state.
  - `SEARCH RETURN` with `MIN` or `MAX` alongside `ALL` returns only the minimum and maximum in `ALL`, and `SAVE` combined with `MIN` or `MAX` and `ALL` or `COUNT` saves only the minimum and maximum instead of every match.
- iTIP: Merging a received update does not copy the `VTIMEZONE` definitions it carries, so an occurrence moved by an external organizer can reference a `TZID` (for example `W. Europe Standard Time`) the stored event no longer defines, and Apple Calendar shows both the original and the moved occurrence.
- OAuth: Loopback redirect URIs without a path (for example `http://127.0.0.1:45678`) are not matched against registered loopback URIs on any port and are rejected by dynamic client registration.
- WebDAV: `PROPFIND` `allprop` returns `DAV:current-user-principal`, so Windows Explorer shows every file and folder under the account name.

## [0.16.26] - 2026-10-11

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- `sd_notify` support.
- JMAP: `Mailbox/set` allows moving a mailbox under a parent that already has a child with the same name, and rejects renames that only change the case of a mailbox name with `alreadyExists`.

## Changed
- Breaking: x86_64 binaries and Docker images (except musl builds) now require a CPU with the x86-64-v2 instruction set (which includes SSE3, SSSE3, SSE4.1, SSE4.2 and POPCNT), and the server refuses to start on older CPUs. Virtual machines using a generic CPU model such as QEMU's "Common KVM processor" are affected. To fix it, set the VM CPU type to `host` or `x86-64-v2-AES` (Proxmox), or switch to the musl build: the `-alpine` Docker tags (for example `stalwartlabs/stalwart:v0.16-alpine`) or the `x86_64-unknown-linux-musl` binary.

## Fixed
- DNSSEC: Use `hickory-resolver` patched fork at https://github.com/stalwartlabs/hickory-dns.
- RocksDB: Blob garbage collection rewrites every stored blob on each compaction of the blobs column family, about once per 128MB of new mail.
- Milter: End-of-headers is not sent to milters that negotiate `SMFIP_NOHDRS` without `SMFIP_NOEOH`, so the transaction stalls until it times out.
- OIDC: When the access token lacks the `claimUsername` claim but has an `email` claim, the account is built from `email` without consulting the userinfo endpoint.
- JMAP: 
  - `onSuccessUpdateEmail` and `onSuccessDestroyEmail` entries in `EmailSubmission/set` that name an existing submission by id update or destroy the Email with the same id instead of the submission's own Email.
  - A `VacationResponse/set` that only sets `isEnabled` on an account without a vacation response activates an empty Sieve script.

## [0.16.25] - 2026-10-05

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed

## Fixed
- JMAP: Creating a `MaskedEmail` with `emailDomain` fails with `forbidden` for every domain when the account has addresses on more than one domain.
- Autodiscover: Requests for a response schema other than Outlook's, such as ActiveSync (`mobilesync`), are answered with the Outlook settings instead of error 601.
- IMAP:
  - `LOGIN` and `AUTHENTICATE` with a wrong, expired or unknown app password or API key are answered with an untagged `NO`, so clients keep waiting for the command to complete until the connection times out.
  - The failed login that exceeds the maximum number of authentication failures is answered with an untagged `NO` before the connection is closed.
- DKIM:
  - A rotation moves the active key to retiring even when its successor fails to publish or propagate, so outgoing mail is sent unsigned until a retry publishes the new key. The DNS write failure is also not logged and the task reports success.
  - Keys created while DNS management was manual, or before DKIM was added to the published records, are never rotated after DNS management becomes automatic. Domains already affected start rotating once a `DkimManagement` task is created for them.
  - After switching DNS management from automatic to manual, a due rotation activates a new key that was never published in DNS, so signatures fail verification, and retiring the old key is retried forever.
- Spam filter:
  - Messages with no text line long enough for a Pyzor digest are checked with the digest of empty input and tagged `PYZOR`.
  - DNSBL answers with several return codes, such as a Spamhaus ZEN listing in both SBL and PBL, are scored for only the first code returned.
  - DNSBL lookups that return "not listed" are cached for 24 hours regardless of the zone's negative TTL.
  - Removing a duplicate training sample of a message reclassified on the same day clears the blob link of the sample that is kept.
- MTA: Queue quotas with an empty `match` expression are never enforced, including the global queue quota created on first start.
- RocksDB: The info log (`LOG`, `LOG.old.*`) grows without limit because log rotation and retention are left at RocksDB defaults.
- WebUI: A blob store read error at startup, such as an S3 authentication failure, stops the web interface from being downloaded.

## [0.16.24] - 2026-09-27

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- DNS: PowerDNS Authoritative provider for automatic DNS record management.

## Changed

## Fixed
- Troubleshoot tool: `TLSA` records are looked up for every MX host, including hosts whose zone is not DNSSEC signed.
- Spam filter:
  - OpenPhish and PhishTank entries containing uppercase characters never match, since message URLs are lowercased while HTTP lookup entries keep their original case. HTTP lookups now match keys case-insensitively.
  - URL shortener links are followed using the lowercased URL, so case-sensitive short links resolve to the wrong destination or not at all.
  - Incremental training never advances its position past the first run, so every retained sample added since then is trained again, and counted again in the reservoir, on each run until it expires.
  - Updating the rules only adds new objects, so upstream changes to existing rules, DNSBL servers, HTTP lookups, lookup keys and file extensions never reach an existing installation.
  - Updating the rules reports success when objects fail to import, or when a configuration error stops the updated settings from being activated.
- JMAP:
  - A `PushSubscription` created within the verification rate limit window of another one on the same account never receives its `PushVerification`, since the blocked verification is dropped instead of being sent once the window expires.
  - A push notification retried after a failed delivery can report an older state than a change queued during the failed attempt, since the older state changes are merged last and overwrite the newer ones.
  - Changes made while a push request is in flight are not delivered until the next change reaches the same subscription, since a successful delivery cancels the pending retry.
  - The VAPID `aud` claim is derived from a hand-written parse of the push URL, so a crafted push URL can make the server sign a token for a push service other than the one the request is sent to.
  - `Email/import` rejects a `blobId` that refers to a `Blob/upload` creation id in the same request (`"#u0"`) with `Invalid blob id.`.
  - `Email/set` with a full `mailboxIds` object identical to the current mailboxes, together with a keyword change, stores the message with IMAP UID 0, so IMAP clients stop seeing it.
- MTA:
  - A node without the `outboundMta` role stops replying to `DATA` and to JMAP submissions once about 1024 messages have been queued on it.
  - MX records are resolved through the DNSSEC-validating resolver even when DANE is disabled.
  - A `DATA` stage Sieve script does not see headers added by milters or MTA hooks, and discards every milter and MTA hook change when it edits the message.
- MySQL: Range deletions and search index removals start with a single unbounded `DELETE` and switch to chunks only after a timeout.
- IMAP: `COPY` and `MOVE` fail with `NO [CONTACTADMIN]` when another session changes the same message at the same time.
- Autodiscover: Implicit TLS ports (993, 995, 465) are advertised with `<Encryption>TLS</Encryption>`, which Outlook reads as STARTTLS.
- HTTP: Idle keep-alive connections are never closed.

## [0.16.23] - 2026-09-21

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- Expressions: `bit_and` function.

## Changed

## Fixed
- MTA: 
  - A mailing list whose recipients include another mailing list is accepted at `RCPT TO` and then rejected at local delivery with `550 5.5.0 Mailbox not found`.
  - DMARC aggregate reports carry two `spf` elements per record and the `version` element of a DMARC aggregate report is written as `1` instead of `1.0`.
  - DSNs generated for an alias rewrite or a list expansion emit a doubled `addr-type` in `Original-Recipient` (`rfc822;rfc822;user@example.org`).
  - DSNs that cannot be written to the store are discarded, the recipients are flagged as notified and the original message is removed from the queue, losing both the bounce and the message.
- POP3:
  - `TOP msg n` counts the `n` lines from the first byte of the message instead of from the first byte of the body.
  - A message whose very first line begins with `.` is not byte-stuffed.
- Spam filter: Moving or copying a message from one account into another creates no training sample, so the classifier never learns from it.
- Sieve: `envelope "orcpt"` yields the bare address for an `ORCPT` supplied over SMTP. It now carries the `addr-type` prefix in every case, as required by RFC 6009.
- ACME: The `_acme-challenge` TXT records published for a DNS-01 authorization are never removed.
- DNS: The DNSSEC resolver queries a single nameserver at a time, working around a `hickory-resolver` race that cancels the TCP retry when two nameservers return a truncated response in parallel.
- Troubleshoot tool:
  - MX records are resolved through the DNSSEC-validating resolver, matching the resolver used by the delivery path.
  - A TLSA lookup that fails or returns bogus records stops the delivery attempt for that host, instead of continuing without DANE.
- OIDC: Bearer tokens that carry no `email`, `preferred_username` or `upn` claim are always authenticated against the default directory.
- Meilisearch: A confirmation timeout is treated as a failed write even when `failOnTimeout` is disabled, so an index whose batches take longer than `pollInterval` x `maxRetries` never completes an indexing task and resubmits the same batch indefinitely.
- WebUI: A failed update no longer takes an `Application` offline.
- FoundationDB: The cached read version is invalidated when any broadcast is received from another node.
- Redis:
  - On a cluster, the rate limiter and the blob upload quota issue `INCR` and `EXPIRE` as a `MULTI`/`EXEC` transaction, whose `MOVED` redirects collapse into a single `EXECABORT` that never refreshes the slot map.
  - A connection that fails because it is addressing the wrong server is returned to the pool and reused, since the recycle check only issues `PING`.

## [0.16.22] - 2026-09-13

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed

## Fixed
- WebDAV: `PROPFIND` responses do not declare the namespace of every requested property on the `DAV:multistatus` element.
- MTA: 
  - SMTP session state obtained before `STARTTLS` is discarded once the TLS handshake completes, as required by RFC 3207.
  - Inbound throttle, outbound throttle and queue quota `match` expressions evaluate their `if`/`then` conditions.
  - DMARC: Messages without an aligned SPF or DKIM pass from a domain that publishes a DMARC policy are reported as `fail` instead of `none` in logs.
  - DMARC: A temporary DNS error on an SPF or DKIM check whose identifier aligns with the author domain produces `temperror` instead of `fail`.
  - DMARC: A policy record without a `p` tag is only applied, as `p=none`, when it contains a `rua` tag, even if it declares `sp` or `np`.
- iMIP: Notification subjects and bodies omit the event start date, time and timezone for recurring events.
- OIDC: Discovery is retried for 30 seconds before the directory is marked as unavailable, so a provider that is still starting up no longer requires a restart.
- WebUI: The cached bundle of an `Application` is discarded when its `resourceUrl` changes or the record is deleted, so the next unpack fetches the new resource.
- DNS: Append `.` to MX record hostnames.
- Recovery mode: Automatic IP banning is disabled during recovery and initial setup.
- FoundationDB: The cached read version is invalidated when a queue refresh or registry change broadcast is received.
- Sieve: Messages filed with `fileinto` by a user script are treated as ham and are no longer moved to Junk when classified as spam.
- IMAP:
  - `SELECT`, `EXAMINE` and `STATUS` on a shared mailbox require the `r` (read) right.
  - `AUTHENTICATE` is refused on clear-text connections unless `allowPlainTextAuth` is enabled, and the greeting and `CAPABILITY` response advertise `LOGINDISABLED` instead of the `AUTH=` mechanisms in that case.
- IMAP, POP3, ManageSieve: Partial commands received before `STARTTLS` or `STLS` are discarded once the TLS handshake completes.
- Network: Inbound TLS handshakes, both implicit and `STARTTLS`, are aborted after the listener's `tlsTimeout`, releasing the connection slot.
- OAuth: A random key is used when the OIDC provider's `encryptionKey` or HMAC `signatureKey` cannot be read, instead of an empty key.
- LDAP: The `{local}` and `{domain}` filter placeholders are escaped.
- JMAP:
  - `CalendarEvent/set` stores `useDefaultAlerts` per user, and `CalendarEvent/get` returns `false` when it was never set.
  - `CalendarEvent/get` returns `null` for `baseEventId` unless the id is a synthetic recurrence instance.
  - `CalendarEvent/get` returns `null` for requested `recurrenceRule` and `recurrenceOverrides` properties on synthetic recurrence instances.
  - `CalendarEvent/get` and `ContactCard/get` return only `id` when the `properties` argument is an empty list, instead of every property.

## [0.16.21] - 2026-09-06

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed
- Sieve: Messages generated by user scripts are DKIM signed through the new `SieveUserInterpreter.dkimSignDomain` setting, which defaults to the account's own domain.

## Fixed
- JMAP:
  - `CalendarEvent/set` requests that ask for scheduling messages are rejected with a `forbidden` error when the account cannot send them.
  - `Calendar/get` and `AddressBook/get` return every property when the `properties` argument is omitted or `null`.
  - EventSource `ping` events advertise the interval in seconds rather than milliseconds.
  - Calendar synthetic ids returned when expanding recurrences identify an occurrence by its recurrence id.
- IMAP: Every command in a pipelined `STATUS` or `FETCH` batch receives its tagged completion, instead of the first failing command dropping the responses for all commands queued behind it.
- WebDAV: Accounts without a storage quota no longer advertise a 4 GiB limit in `DAV:quota-available-bytes`.
- MTA: Inbound DMARC and TLS aggregate reports that a reporter sends more than once are imported again as a duplicate entry.
- Spam filter: Domain and URL blocklists are queried only for text written as a link.
- iTIP: Detaching an occurrence that the recurrence rule already generates is sent as a `METHOD:REQUEST` carrying the `RECURRENCE-ID` instead of a `METHOD:ADD`.
- Sieve: `fileinto :specialuse` and `specialuse_exists` accept special-use attributes in the `\Trash` form.
- LDAP: Active Directory servers that answer an unauthenticated bind (a non-empty DN with a zero-length password) with success no longer authenticate accounts without a password.
- Network: Listeners bound to the unspecified IPv6 address (`[::]`) fall back to IPv4 when socket creation fails with `EPROTONOSUPPORT`.
- OpenTelemetry: log exporter does not include the parent span's attributes.

## [0.16.20] - 2026-08-30

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- System for Cross-domain Identity Management (SCIM) v2 (*Enterprise*):
  - Core Schema ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html))
  - Protocol ([RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html))
  - Cursor-Based Pagination ([RFC 9865](https://www.rfc-editor.org/rfc/rfc9865.html))
  - Interoperability Profile ([draft-zollner-scim-interop-profile](https://datatracker.ietf.org/doc/draft-zollner-scim-interop-profile/))
  - IPSIE lifecycle profile ([draft-schreiber-scim-ipsie-profile](https://datatracker.ietf.org/doc/draft-schreiber-scim-ipsie-profile/))
- JMAP: `CalendarEvent/set` support for updating and deleting synthetic ids (#2925).
- Calendar: 
  - Conference links in calendar invites and email alarms.
  - Translations for Arabic, Brazilian Portuguese, Bulgarian, Chinese Simplified, Chinese Traditional, Croatian, Czech, Finnish, Hebrew, Hindi, Hungarian, Indonesian, Japanese, Korean, Lithuanian, Norwegian Bokmål, Persian, Romanian, Russian, Slovak, Slovenian, Thai, Turkish, Ukrainian and Vietnamese.

## Changed
- Calendar: Updated HTTP RSVP page.

## Fixed
- DANE:
  - `TLSA` records are looked up whenever the MX RRset is signed, even when the MX host's own zone is not.
  - Mandatory DANE failures are permanent rather than temporary, bouncing messages that should be delayed.
  - Valid but unusable `TLSA` records fall back to the configured TLS strategy, permitting cleartext delivery where TLS is required.
- S3: Fix outdated upstream `af-south-1` region configuration.
- Setup wizard: SQL directories set to use the main data store are now validated against the data store being configured.
- CardDAV: Delete default address book id when deleting the default address book.
- Redis: Sentinel deployments configured with `rediss://` URLs now connect to the master over TLS instead of silently falling back to cleartext.
- Email: Generated `Message-ID` headers use the hostname of the node that built the message instead of the configured server hostname.
- MTA: 
  - Do not send DMARC reports to local domains.
  - Messages addressed to an `inboundReportAddresses` match are only discarded when they actually contain a report (#1088).
- Directory: Impersonation using the recovery admin fails when the impersonated account has not logged in before (LDAP and SQL directories).
- WebUI: Failed logins open the browser's native credential prompt.
- Cluster: Expired node id leases are released periodically rather than only during startup, so entries for removed nodes no longer remain `Stale` or `Inactive` indefinitely.

## [0.16.19] - 2026-08-24

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- WebUI: `oauthClientId` setting in `Application`, which allows the WebUI to use a different OAuth client than the default.
- Sieve: `env.spam.score` and `env.spam.is_spam` variables, which expose the spam filter result to system scripts running at the `DATA` stage.
- CalDAV: `vCardVersion` setting in `AddressBook`, which allows the default vCard version to be specified when the client does not request a specific version.

## Changed
- MySQL & MariaDB: Key columns are now `VARBINARY(255)` with a full-length primary key instead of `TINYBLOB`. Note: Existing deployments should run, once per table, for each of the tables `a`, `d`, `e`, `f`, `g`, `h`, `j`, `k`, `l`, `m`, `n`, `o`, `p`, `q`, `r`, `s`, `t`, `u`, `w`, `x` and `y` the command `ALTER TABLE a MODIFY k VARBINARY(255) NOT NULL;`.

## Fixed
- ACME:
  - Order and authorization failures are never logged, so an order rejected by the CA.
  - An order rejected by the CA marks the renewal task as permanently failed.
- CalDAV:
  - Attendee addresses whose `mailto:` URI percent-encodes a full `name-addr` are silently dropped from the scheduling snapshot.
  - Attendees whose calendar user address cannot be parsed should be flagged with `SCHEDULE-STATUS=3.7`.
  - The RSVP link in an iMIP invitation stamps `PARTSTAT` on the organizer's copy of the event only, leaving a local attendee's own copy at `NEEDS-ACTION` and sending the organizer no reply.
  - `MKCALENDAR`, `MKCOL` and `PROPPATCH` store the display name, description, time zone and the other per-user properties under the authenticated account rather than the account that owns the collection.
- Directory: 
  - An empty column, attribute or claim returned by an external directory is synchronized as an empty string rather than a missing value.
  - `/api/discover` splits the account name on `@` without accounting for the `%` master user separator or the recovery administrator.
- FoundationDB: Older chunked entries are not deleted.
- IMAP: `SETACL` and `DELETEACL` fail to resolve an identifier spelled with uppercase characters.
- iMIP: Invitations, replies and cancellations reference a `TZID` parameter with no matching `VTIMEZONE` component whenever the event was stored without one.
- JMAP:
  - `AddressBook/get`: A new account's default address book is never recorded.
  - `Email/get` and `Email/parse` with `fetchAllBodyValues` return body values only for the parts listed in `textBody` or `htmlBody`, omitting every other `text/*` part in `bodyStructure`.
  - `Email/set` writes display names as an RFC 2047 encoded-word wrapped in a quoted-string, which RFC 2047 forbids.
  - `Mailbox/set`, `AddressBook/set` and `Calendar/set` store `isSubscribed` and the other per-user properties under the authenticated account rather than the account named in the request.
  - `Principal/query` returns no results when the `name` or `email` filter is spelled with uppercase characters.
  - `FileNode/set`: File nodes created over JMAP are returned with a `<D:href>` holding the raw name over WebDAV.
- Meilisearch:
  - Queries return at most 1000 results, as the `maxTotalHits` pagination setting is left at the Meilisearch default.
  - Searches combining several terms return documents that match only some of them.
  - A task confirmation timeout is reported as a success when `failOnTimeout` is disabled.
- Import: `--import` always aborts with the target database already containing data in the key range being imported.
- MTA:
  - A domain `catchAllAddress` pointing to a mailing list or a sub-addressed mailbox is accepted at `RCPT TO` and then rejected at local delivery with `550 5.5.0 Mailbox not found`.
  - `is_local_address()` and `is_local_domain()` expression functions do not match an address or domain spelled with uppercase characters.
  - Relay routes are rejected with `host resolves loopback address`, which prevents relaying through a local proxy or tunnel.
- MySQL, MariaDB & PostgreSQL: Range scans, range deletions and store purges run as a single unbounded statement, so on servers that enforce a statement timeout they abort on large accounts and tasks such as account deletion can never complete.
- Network: `local_port` and `local_ip` report the address Stalwart is bound to rather than the address the client connected to when the connection arrives through a trusted proxy.
- Task manager:
  - `totalDeadline` is not enforced on tasks that fail with a specific retry time.
  - Indexing tasks are dropped after `maxAttempts` failures, so a search store that is unavailable or overloaded leaves messages permanently missing from the index.
  - Indexing tasks are dropped when the document metadata read returns no data, which can happen on SQL read replicas that have not yet caught up with the primary.
  - The DNS management task republishes the DKIM records of retired keys that the DKIM rotation task had already removed from the zone.
- Sieve: `spamtest` returns only `1` or `10` (and `spamtest :percent` only `0` or `100`), so scripts cannot act on intermediate spam scores.
- Spam filter: `MIME_BAD` is tagged whenever the declared `Content-Type` of an attachment is not byte identical to the type detected from its magic bytes.

## [0.16.18] - 2026-08-17

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- Reporting: `inboundReportMaxSize` setting, which bounds the size of a decompressed inbound DMARC or TLS report (default 25MB).
- RocksDB: `cacheSize` setting, which bounds the total memory shared by the block caches of every column family (default 128MB).

## Changed
- ASN & GeoIP: Default data source URLs now point at the ip-location-db GitHub releases, as the previously used npm packages are no longer updated. Existing installations keep their configured URLs and should update them following the [ASN and GeoIP documentation](https://stalw.art/docs/server/asn).
- JMAP: `Identity/get` keeps identities in sync with the account's e-mail addresses.
- MTA: Queue scheduler no longer rescans the queue from the earliest pending event and coalesces bursts of delivery completions into a single scan.
- RocksDB: 
  - Column families are tuned for the access pattern of the data they hold.
  - Range iteration uses bounded iterators and no longer reads values when only keys were requested.

## Fixed
- JMAP:
  - Setting `uploadTtl` to 1ms triggers panic.
  - `CalendarEvent/set` does not assign `organizerCalendarAddress` nor send scheduling messages when an event is created with participants.
  - `CalendarEvent/get` omits `isOrigin` when it is listed explicitly in `properties`.
  - `CalendarEventNotification/changes` and `FileNode/changes` reject with `cannotCalculateChanges` the state that `/get` returned for an account with no change history.
  - `CalendarEvent/set` and `ContactCard/set` do not write a vanished tombstone for the previous CalDAV/CardDAV href when `calendarIds` or `addressBookIds` moves an item between collections.
- CalDAV: Attendee addresses that percent-encode a display name into the `mailto:` URI are queued verbatim.
- Calendar: Recurring events disappear from CalDAV time-range `REPORT`s and JMAP `CalendarEvent/query` results a few years after their first occurrence.
- WebDAV:
  - When a file node references a parent folder that no longer exists, any request on a file collection panics.
  - `MOVE` on a folder honors a `Depth` header of `0` or `1` instead of always moving the whole subtree.
- MTA: 
  - DSN bounces are emitted with a malformed `Message-ID` wrapped in doubled angle brackets.
  - Delivery to any MX host whose name is an IDN A-label fails permanently.
  - Queue strategy and quota expressions that branch on `source` never match at enqueue.
  - MTA-STS:
    - Policies in `testing` mode are enforced, turning any TLS error into a permanent failure.
    - `mx` patterns published as U-labels never authorize the MX host they name.
  - DMARC:
    - Alignment compares identifiers in their A-label form.
    - External reporting addresses published as U-labels are rejected as unauthorized.
- Spam filter:
  - Some rules misfire on internationalized addresses when the envelope and the headers spell the same domain in different label forms.
  - Punycode labels that do not re-encode to the label they came from are no longer decoded.
- WebPush: Validate push URL and use `application/octet-stream` as `Content-Type` for encrypted payloads.
- Directory:
  - Local group membership is cleared when the external directory is configured with a group claim or attribute that it does not return.
  - LDAP: Directories that store aliases as additional values of the primary address attribute provision no aliases.
  - Mail addressed to a domain alias is rejected with `550 Relay not allowed`, unless the domain's primary name happened to be resolved earlier and is still cached.
- RocksDB: `bufferSize` setting was applied to the unused default column family and had no effect.
- Sieve: `include` statements fail to find system and user global scripts whose name contains uppercase characters.
- Task manager: `totalDeadline` is measured from the time a task was created instead of its first failed attempt.

## [0.16.17] - 2026-08-10

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- IMAP:
  - `UIDBATCHES` extension ([RFC 10022](https://www.rfc-editor.org/rfc/rfc10022.html)).
  - `UIDONLY` extension ([RFC 9586](https://www.rfc-editor.org/rfc/rfc9586.html)).
  - `MESSAGELIMIT` and `SAVELIMIT` extensions ([RFC 9738](https://www.rfc-editor.org/rfc/rfc9738.html)).
- WebDAV: `Range` and `If-Range` header support on file downloads ([RFC 7233](https://www.rfc-editor.org/rfc/rfc7233.html)) (#2377).
- Spam filter: `url_original` expression variable for `Url` rules.

## Changed
- Memory allocator: Replaced the unmaintained `jemallocator` crate with `tikv-jemallocator` (contributed by @checkraisefold).
- ACME registry: Use `description` as label property.

## Fixed
- MTA: 
  - Certificates for domains publishing an enforcing MTA-STS policy are always validated, even in the fallback TLS strategy.
  - DSN delivery date uses wrong timestamp.
  - `FUTURERELEASE HOLDUNTIL` uses Unix timestamps instead of RFC 3339 date-times.
- JMAP:
  - `EmailSubmission/query` filtering on `undoStatus` contradicts `EmailSubmission/get`, reporting held `FUTURERELEASE` submissions as `final` instead of `pending`.
  - `EmailSubmission/get` requests without an `ids` argument iterates the wrong index.
- CardDAV: `Accept: text/vcard` version negotiation is ignored whenever another parameter such as `q` or `charset` follows `version=`.
- Calendar: Server-side scheduling messages place the `text/calendar` part outside the `multipart/alternative` and disposed as an attachment.
- Sharing: Accounts holding the `impersonate` permission never have their ACL grants collected, so shared items are never listed in JMAP sessions, CalDAV/CardDAV discovery or IMAP.
- IMAP:
  - `COPY`/`MOVE` into a shared folder fails with `NO [ALREADYEXISTS]` when the destination account already holds the message, leaving the message in the source mailbox and clients in a retry loop.
  - `BODYSTRUCTURE` and `ENVELOPE` return MIME parameters, `Content-Description`, subjects and display names as raw UTF-8 even to sessions that never enabled `UTF8=ACCEPT`.

## [0.16.16] - 2026-08-02

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- JMAP Email Delivery Push Notifications ([draft-ietf-jmap-emailpush-03](https://datatracker.ietf.org/doc/draft-ietf-jmap-emailpush/))
- MTA: Allow System Sieve scripts to access `orcpt` during the `DATA` stage.

## Changed
- S3: `accessKey` can now be read from an environment variable or file.

## Fixed
- Meilisearch: Verify index existence using `GET` instead of creating a new task which times out on busy servers.
- Branding: Stalwart logo flashes before the per-tenant logo is loaded on the login page.
- Calendar: iMIP and alarm notification messages embed the default logo using bare `LF` line endings, producing a single 4247 octet line that strict SMTP relays reject with `line too long`.
- DMARC: Failure reports state `Identity-Alignment: none` when a mechanism authenticated successfully but against an identity that is not aligned with the `From` domain.
- Redis: Task and queue locks are never released after a worker dies, because failed lock attempts refresh the lock expiry.
- Recovery mode: Download WebUI if missing.
- Logging: The systemd journal tracer omits the parent span's fields.
- MTA: 
  - `BDAT` chunks sent without a valid `MAIL FROM` are answered with `552 5.3.4 Message too big for system` instead of `503 5.5.1`.
  - A `maxMessageSize` of `0` rejects every message with `552 5.3.4 Message too big for system` instead of disabling the size limit.
- Windows: Listeners bound to the unspecified IPv6 address (`[::]`), including all defaults, refuse IPv4 connections such as `127.0.0.1`, since `IPV6_V6ONLY` is enabled by default on Windows.

## [0.16.15] - 2026-07-26

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed

## Fixed
- JMAP:
  - `Email/copy` should return `alreadyExists` when copying a message to a mailbox that already contains it.
  - `Email/copy` with `onSuccessDestroyOriginal` destroys the copy's creation id instead of the source Email id.
  - `CalendarEvent/set` does not generate a `uid` on create when the client omits it.
  - `CalendarEvent/set` does not refresh the `updated` property (iCalendar `DTSTAMP`) on create or update.
  - `EmailSubmission/set` rejects valid recipients whose domain is itself a public suffix (e.g. `gov.in`, `co.uk`).
  - Requests are rejected with `notRequest` when a method name contains a JSON-escaped solidus (e.g. `Core\/echo`).
- MTA: Panic when MTA-STS is disabled and a remote MTA fetched `/.well-known/mta-sts.txt`.
- Auth: Scoped credentials with `SysApiKeyCreate` or `SysApiKeyUpdate` permissions can regain its own account's full rights.
- Web Push: Valid VAPID keys are rejected when PEM-encoded with explicit EC parameters, in SEC1 (`EC PRIVATE KEY`) format, or with a leading byte-order mark.
- Encryption at rest: Appended messages are encrypted for accounts that did not opt in to `encryptOnAppend`.
- Cache: Account caches silently discard entries larger than a single `quick-cache` shard, causing constant database rebuilds.
- Registry: Id references (e.g. `#certificate-...`) fail to resolve on `defaultCertificateId`, `defaultAdminRoleIds`, `listenerIds` and `publicKey`.
- Search: `reindex` drops calendar and contact index tasks for accounts with fewer than a full batch of items.
- Migration: Abort `--import` when the target already contains data in the key range being imported.
- Cluster: Broadcast subscriber re-subscribes after every message, losing bursts of cluster broadcasts during the reconnect window.
- Enterprise: Per-tenant logo is not shown on the OAuth login password and OTP screens, which are served from the server's canonical host rather than the tenant domain.

## [0.16.14] - 2026-07-20

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- Use of Voluntary Application Server Identification (VAPID) in JMAP Web Push ([RFC 9749](https://datatracker.ietf.org/doc/html/rfc9749)).

## Changed

## Fixed
- IMAP:
  - Mailbox object-quota only enforced in JMAP.
  - Pipelined `STORE` and `EXPUNGE` can execute out of order.
- JMAP: 
  - Read-only sharee cannot set `isSubscribed` on a shared mailbox.
  - Web Push payloads with `Content-Encoding: aes128gcm` should not be base64-encoded but sent as raw bytes.
  - Stale push subscription can block verification of a new one.
  - `PushSubscription/set` rejects the unpadded base64url keys the W3C Push API produces.
  - `Email/import` does not send push notifications for imported messages.
  - `CalendarEvent/set` silently ignores `ifInState`.
- CalDAV: `calendar-query` REPORT returns empty calendar-data for JMAP-created events.
- MTA: 
  - DMARC is skipped when MAIL FROM SPF is unavailable.
  - `queue_name` variable not available in rate limiter expressions.
- Calendar: 
  - No expanded occurrences are returned for a daily recurrences crossing DST.
  - Uppercase `MAILTO` calendar addresses become invalid SMTP recipients.
  - Scheduling invitations on a shared, non-owned calendar fail with `MAIL FROM unauthorized`.
- HTTP: Disable `allowedEndpoints` expression in recovery mode.
- Telemetry: Tasks are serialized to the wrong store when using separate stores for telemetry and data.

## [0.16.13] - 2026-07-12

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- FreeBSD support.

## Changed

## Fixed
- OAuth resource indicators: Accept `imap`, `smtp`, `pop3` and `sieve` as valid resource indicators for OAuth access tokens.
- PostgreSQL: Incomplete channel binding implementation.
- JMAP:
  - VacationResponse: `isEnabled` reset to false whenever properties are changed.
  - Capabilities: Return RFC-3339-conformant UTCDate literals in capabilities: min `0001-01-01T00:00:00Z`, max `9999-12-31T23:59:59Z`.
- Directory: Update local groups only when the external directory includes a group attribute.
- DNS Management: 
  - CAA management deletes too third-party CAA entries.
  - Multiple provider fixes (see `dns-update` crate changelog).
- Reject invalid duration values (e.g. `1h30m`).
- Branding: Custom logos for domains do not work.
- Sieve: add `Received` headers to auto-generated messages and detect loops.
- MTA: Resume queue processing does not work.
- Misconfigured in-memory store cannot be recovered in recovery mode.

## [0.16.12] - 2026-07-06

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- DKIM2 implementation ([draft-ietf-dkim-dkim2-spec-04](https://datatracker.ietf.org/doc/draft-ietf-dkim-dkim2-spec/)).
- DMARCbis implementation:
  - Domain-based Message Authentication, Reporting, and Conformance (DMARC) ([RFC 9989](https://datatracker.ietf.org/doc/html/rfc9989))
  - DMARC Aggregate Reporting ([RFC 9990](https://datatracker.ietf.org/doc/html/rfc9990))
  - DMARC Failure Reporting ([RFC 9991](https://datatracker.ietf.org/doc/html/rfc9991))

## Changed

## Fixed
- DANE: Treat DNSSEC `bogus` as a temporary failures to prevent downgrade attacks.
- OIDC provider: 
  - `ECDSA` private key support for `SEC1` format.
  - Allow ports in `redirect_uri` for loopback addresses.
- OIDC directory: 
  - Removing a user from all groups does not sync the changes correctly.
  - Fetch `name` and `group` claims from userinfo endpoint when missing from the JWT token.
- PostgreSQL: Include error chain in error messages.
- Prometheus: event counters are exported with incorrect metric names.
- Registry: Changing the type of an existing account from `user` to `group` panics.
- Masked emails: Return `UnknownRecipient` only for disabled or expired masked emails.
- IDN: `sanitize_email` rejects valid Punycode domains.
- Auto-ban: IP block expiration ignores per-reason ban durations.
- Meilisearch: Limit the text search scope using `attributesToSearchOn`.
- CalDAV: `calendar-query` REPORT returns invalid HTTP `404` when no events match the query.
- Snowflake past id generation fails when the provided duration is longer than 4 years.
- Calendar scheduling: Wrong RSVP base URL is used.
- Network listener: Accept loop spins all CPU cores with no back-off when the process hits `EMFILE` (too many open files).
- Cluster: Broadcast MTA queue refresh events to all nodes.

## [0.16.11] - 2026-06-25

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- Encryption-at-rest: Support for `AES-256-GCM` and `ChaCha20-Poly1305` for S/MIME (#161).
- S3: Support for `allowInvalidCerts` option to allow connecting to S3 endpoints with invalid TLS certificates.
- Redis Sentinel support as an in-memory store and cluster coordinator backend (#2430).

## Changed

## Fixed
- DANE: Verify DNSSEC is supported by the resolver before attempting to validate TLSA records.
- TLS: Update search index when file-backed certificates are refreshed.
- JMAP: `Principal/query` returns broad results when a `name` or `email` filter cannot be resolved.
- Webhooks: event IDs collide for same event type emitted in the same second.

## [0.16.10] - 2026-06-21

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- International Domain Names (IDN) support (#207).
- OAuth:
  - OAuth Profile for Open Public Clients ([draft-ietf-mailmaint-oauth-public](https://datatracker.ietf.org/doc/draft-ietf-mailmaint-oauth-public/))
  - Client secret verification for confidential clients.
- HTTP: Add `redirectRoot` option to `Http` object to allow redirecting requests to the root path to a different path (e.g. `/account`).
- ACME: `reuseKey` option to allow reusing private keys in renewals.
- IMAP: 
  - IMAP Extension for Object Identifiers ([draft-ietf-mailmaint-imap-objectid-bis](https://datatracker.ietf.org/doc/draft-ietf-mailmaint-imap-objectid-bis/))
  - `GETJMAPACCESS` command to discover the JMAP session resource URL (#2736).

## Changed

## Fixed
- JMAP conformance (pass the [jmap-test-suite](https://github.com/jmapio/jmap-test-suite) tests):
  - Methods are only available if their capability is in `using`.
  - Reject requests that do not specify `application/json` in the `Content-Type` header.
  - Require `accountId` argument on requests.
  - Return unparsable ids in `notFound` / `notUpdated` / `notDestroyed` / `notCopied` instead of dropping them.
  - Default calendars and address books are not subscribed by default.
  - `*/set`: Unchanged immutable `id` property is rejected on update.
  - `*/query` and `*/queryChanges`: null` rejected as `notRequest`.
  - `Email/query`:
    * Improper `anchor` handling.
    * Total miscount when `collapseThreads` is enabled.
    * Wrong sort order on `hasKeyword`, `allInThreadHaveKeyword`, and `someInThreadHaveKeyword` conditions.
    * Non-standard header values are not searchable.
  - `Email/copy`: Take the source message id from the value's `id` property.
  - `Email/set`: Bump reference-resolution max_depth from 1 to 2.
  - `Email/import`: Reject blobs that do not contain valid messages.
  - `EmailSubmission/set`: return `sendAt` and `undoStatus` in the created response.
  - `Mailbox/set`: Return `alreadyExists` instead of `invalidProperties` when creating a mailbox with an existing name.
  - `SearchSnippet/get`: incorrect response structure.
  - `Thread/changes`: emit a container delete when a thread becomes empty.
  - `VacationResponse/set`: incorrect singleton handling.
- IMAP: Discard oversized non-synchronizing literals (#2768).
- DANE: Improper `TLSA` record validation (#2328 - credits to @vdukhovni).
- OIDC: Add default domain name to groups that are not email addresses.
- RocksDB: Enable blob garbage collection to reclaim disk space from deleted blobs.
- Sieve: `include` statements ignore capitalisation of sub-script names (#1643)
- Cache: Invalidate negative email caches when an account is created.
- Troubleshoot tool: Use the configured source IP address when connecting to remote servers (#2867).

## [0.16.9] - 2026-06-15

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- ACME: Allow specifying a preferred certificate chain.

## Changed

## Fixed
- JMAP: `*/changes` methods leak ids of non-shared objects (reported by @5ud0er).
- Sieve: Do not allow invalid certs in `http_header` function.
- FoundationDB: Fix read version cache expiration logic.
- MTA: Re-scheduling or editing a queued message reports success but persists nothing for recipients in a non-`default` virtual queue.
- CardDAV: Version requests included in `address-data` are ignored.
- ACME: Add freshness check when renewing certificates.
- Autodiscover v2: Read email address from query parameters.
- Sieve: Do not keep copies of redirected messages when `keep` is not specified.
- Registry: Object ids are parsed as numbers.

## [0.16.8] - 2026-06-06

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed
- OAuth: Rework access tokens to an `AES-256-GCM-SIV` AEAD format that carries the account name for proxy routing.
- Added more internal TLDs to the domain validation.

## Fixed
- MTA: 
  - Sub-addressing with external directories returns `550 Mailbox not found`.
  - Disabled aliases continue receiving messages.
- JMAP for File Storage: `FileNode/get` returns a stale state string.
- Make `SieveSystemInterpreter.defaultReturnPath` and `MtaQueueQuota.match` optional expressions.
- Rate limiter panics when periods under 1 second are used.
- CalDAV/CardDAV: Calendar events, contacts, calendars and address books deleted via JMAP do not write a vanished tombstone.
- DNS updater: bump to `dns-update-v0.5.1`.

## [0.16.7] - 2026-05-28

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- RateLimit header fields for HTTP ([draft-ietf-httpapi-ratelimit-headers-10](https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-ratelimit-headers-10))
- MTA: Implement `spamtest` in trusted Sieve scripts.

## Changed

## Fixed
- Log rejected messages to tracing store.
- MTA:
  - Always update next DSN notify times.
  - Expand lists and resolve catch-all addresses when building autogenerated messages.
- Sharing: Includes resource that themselves carry a direct ACL grant and are leaves.
- Tasks cannot be deleted in OSS builds.
- Directory: Per-domain external directory resolution fails.
- DNS updater: Keep external `TXT` records when updating RRSet.
- HTTP: Reject requests from blocked IPs when `Keep-Alive` is enabled.

## [0.16.6] - 2026-05-20

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- Added 58 new DNS provider integrations (see [dns-update](https://github.com/stalwartlabs/dns-update/blob/main/CHANGELOG.md#dns-update-040) crate for details).
- DNS updater: Log DNS record types and values.
- Sieve: Allow User Sieve scripts to access `orcpt`.
- MTA: Log when messages are rejected or discarded by the spam classifier.

## Changed
- Bump JMAP File Storage to [draft-ietf-jmap-filenode-14](https://datatracker.ietf.org/doc/html/draft-ietf-jmap-filenode-14).
- Accept password hashes with `$` or `{` prefixes as secure secrets.

## Fixed
- DAV: `acl-principal-prop-set` REPORT enforced the wrong privilege.
- JMAP: `Thread/get` did not filter by per-mailbox ACLs on shared accounts.
- IMAP: `UID FETCH N:*` could miss messages moved into a SELECTed mailbox by another connection.
- DNS updater:
  - Skip `v=spf1 a -all` records for apex domains.
  - RFC2136 TSIG: regression related to multiplexer.
  - Route53: Chunk `TXT` records when they exceed 255 characters.
- ACME: 
  - Update `defaultCertificateId` when renewing a certificate that is currently set as default.
  - Perform `DNS-01` authorizations sequentially to avoid race conditions in some DNS providers.
- Allow internal TLDs and special characters in e-mail addresses.
- Websocket: Perform case insensitive matching during upgrade.
- LDAP: Synchronize accounts when expanding mailing list recipients.
- Sieve: `replace` action adds an extra `From` header.
- ACL: Orphaned ACL entries for deleted accounts cause JMAP session errors.

## [0.16.5] - 2026-05-11

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- `is_ip_in_cidr` expression function for CIDR matching.

## Changed
- Bump `mail-auth` to 0.9 (which bumps `hickory-resolver` to 0.26).
- Deprecated RFC2136 SIG(0) support as it is no longer supported by `hickory`.

## Fixed
- JMAP: 
  - Patching ids containing digits in JSON Pointers fails.
  - Patching nested objects with `null` values fails.
- External directories:
  - SQL: Return `Failed` instead of `Error` when the query returns no results.
  - LDAP: Impersonation fails when the user has not logged in before.
- Network: Attempt binding to IPv4 when binding to IPv6 fails with `EAFNOSUPPORT` error.
- Bootstrap: Timeout after 30 seconds when probing the data store.
- HTTP: Use permissive CORS headers for `.well-known` endpoints.
- ACME: 
  - Include apex domains when requesting certificates for subdomains.
  - Use the public suffix list to determine the zone name when no origin is provided.
- MTA:
  - Allow rescheduling recipients with permanent failures.
  - Process reports using original `RCPT` before rewriting.
- Autodiscover v2 endpoint unreachable.
- DNS update (via `dns-update` crate):
  - OVH + Google Cloud DNS: Fix FQDN handling for `MX` and `SRV` records.
  - Route53: Fix changeset error resolution.
  - deSEC: Use empty `subname` for apex records instead of `@`, which the API rejects.
  - Cloudflare: Wrap `TXT` record content in double quotes (RFC 1035) to suppress dashboard warnings.
- iCalendar/JSCalendar (via `calcard` crate):
  - Support `STATUS:CANCELLED` mapping from `VTODO` to JSCalendar.
  - Fixed duration parsing for zero duration `PT0S`.

## [0.16.4] - 2026-05-05

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed

## Fixed
- Live tracing in community and OSS versions.
- Timezone changes from the `AccountSettings` object return `invalidProperties`.
- `mail-parser` panic with certain messages containing corrupted attachments.
- Pagination by anchor for queued messages, tasks and metrics.
- Spam filter: Use original instead of rewritten `RCPT` on checks.
- JMAP:
  - References in nested objects not resolved.
  - `AddressBook/query` fetches wrong resources.
- Import tool fails to restore registry entries.
- FDB: Allow multiple FoundationDB instances in the same process.
- Autoconfig: Return `%EMAILADDRESS%` when no email address is provided.
- Quota: Include Sieve scripts in quota recalculations.

## [0.16.3] - 2026-04-30

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added

## Changed
- Replaced `STALWART_HTTPS_PORT` with `STALWART_PUBLIC_URL`.
- App Passwords now begin with `app_` instead of `app ` to avoid issues with some clients that do not support spaces in passwords.

## Fixed
- Directory: 
  - Invalidate caches when group memberships change on an external directory.
  - OIDC: errors instead of "failed to decode token".
  - OIDC: Recovery admin access.
  - User impersonation.
- Tasks:
  - Delete locked tasks.
  - Queue pagination by anchor.
- Log viewer: All events show as `INFO`.
- Registry: Allow changing object variants.
- Node id renewal.
- DNS Updater: Fix Route53 serialization format.

## [0.16.2] - 2026-04-28

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- OIDC: Fallback to `userinfo` endpoint when JWT token does not contain an email claim.
- S3: `verifyAfterWrite` option to verify that objects have persisted after writing.

## Changed
- Allow HTTP to be used for configuring the server.

## Fixed
- LDAP: Generate valid `credentialId` when there are password changes.
- TLS: Disable cipher suited option disables wrong ciphers.
- DNS Updater:
  - BunnyDNS: Use subdomain as name of record instead of FQDN.
  - RFC2136: Chunk TXT records.
- Skip invalid entries in log files.

## [0.16.1] - 2026-04-25

If you are upgrading from v0.16.x, replace the binary (or run `docker pull`). If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- OIDC: Extract username from JWT token.
- `system('node_hostname')` and `system('node_role')` expression variables to retrieve the local node hostname and cluster role respectively.

## Changed

## Fixed
- JMAP:
  - Invalid `receivedAt` headers after importing (#2939).
  - Sorting order issues when emails lack `receivedAt` headers.
- IMAP: Fix `BINARY` fetch responses (#2940).
- WebDAV: Fix ACL validation for target folders.
- ACME: Allow requesting apex domain certificates.
- Hostname issues: 
  - Accept RFC 6761 reserved TLDs during bootstrap.
  - Allow hostnames without TLDs in remote server settings.
- Reverse proxy issues.
- OSS builds.
- DNS Updater:
  - RFC2136: TSIG secret not base64 decoded.
  - Google DNS: Chunk TXT records when they exceed 255 characters.
  - Cloudflare: 
    - Fix `CAA` record updates.
    - Check zone subdomains when finding zones

## [0.16.0] - 2026-04-20

This version includes **multiple breaking changes**. If you are upgrading from v0.15.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_16.md) for more information on how to upgrade from previous versions.

## Added
- [Web UI](https://github.com/stalwartlabs/webui) rewritten from the ground up using the JMAP management API, featuring a refreshed design and addressing 76 enhancement requests and bug fixes.
- [CLI](https://github.com/stalwartlabs/cli) rewritten from the ground up to use the JMAP management API.
- Security enhancements:
  - Password strength enforcement using the `zxcvbn` algorithm
  - Password expiration, rotation policies and IP address restrictions for user accounts
  - App Passwords with limited access (#1609), labels (#2255), IP address restrictions and expiration dates
  - API keys with limited access, labels, IP address restrictions and expiration dates
  - Auto-ban comments and details about the triggering event (#1321)
  - Auto-ban expiration after a configurable time period (#964)
- DNS Management:
  - Automatic DNS management of `MX`, `TXT`, `CNAME`, `SRV`, `CAA` and `TLSA` records (#463 #1017 #1419 #2438 #1370 #1406 #1371)
  - Automatic update of `TLSA` records when ACME certificates change (#1664)
  - RFC2136 `SIG(0)` support (#856)
  - Route53 provider support (contributed by @jimmystewpot)
  - Google Cloud DNS provider support (contributed by @jimmystewpot)
  - Bunny provider support (contributed by @angeloanan)
  - Porkbun provider support (contributed by @jeffesquivels)
  - DNSimple provider support (contributed by @NelsonVides)
  - Spaceship provider support (contributed by @matserix)
- DKIM:
  - Automatic DKIM key generation, rotation and DNS management (#368 #961)
  - Store DKIM keys in the database (#1264)
  - Ignore insecure signatures when verifying DKIM (#1068 #467)
- ACME/TLS:
  - `DNS-PERSIST-01` ACME challenge support (#2837)
  - Renew certificates on demand, view certificate details (#675 #1162 #2566)
  - `CAA` record support (#468) with `accounturi` parameter (#1933)  
  - `TLSA` records publishing restricted to `3 1 1` and `2 1 1` (#2193)
- OIDC and OAuth:
  - JWT token validation without requesting userinfo from the OIDC provider.
  - Audience (`aud`) claim (#2603) and scope validation support.
  - Groups support (#1448)
  - RFC 7636 - Proof Key for Code Exchange by OAuth Public Clients
- LDAP:
  - Separate filter for groups (#1841)
  - Improve support for OpenLDAP schemas (#760)
  - Improve and simplify LDAP settings (#2194 #2174)
- Directory:
  - Masked email addresses for enhanced privacy (*Enterprise*)
  - Domain aliases (#583)
  - E-mail alias descriptions and option to disable aliases (#506)
  - Account archiving and un-deletion (#2767) (*Enterprise*)
  - Per-domain directory backends (*Enterprise*)
- Account configuration and discovery:
  - Automatic Configuration of Email, Calendar, and Contact Server Settings ([draft-mailmaint-uaautoconf-04](https://datatracker.ietf.org/doc/html/draft-eggert-mailmaint-uaautoconf-04)) (#2201)
  - MS Autodiscover V2 support (#679)
- Sieve: Allow deactivating scripts without deleting them (#1251).
- Tracing: Enable events only mode (#2276)
- Clustering:
  - Automatic cluster node ID generation and management.
  - Unified cluster management (#960)
  - Outbound MTA role (#1692)

## Changed
- Replaced REST API with JMAP API (#2262 #959 #1480)
- Removed support for Authenticated Received Chain (ARC) sealing ([learn more](https://mailarchive.ietf.org/arch/msg/dmarc/KvX3-H1SL0Gh3IDl7FuR2hoR87M/)).
- Directory: Removed `smtp`, `imap` and `memory` directory backends.
- Use `aws-lc` for cryptographic operations instead of `ring`.
- Use `rustls-platform-verifier` for TLS certificate verification instead of `webpki` (#247).

## Fixed
- Directory:
  - Cannot remove built-in "admin" role from user once it was assigned (#1467)
  - Delete associated records (#963)
  - Updated Role permissions not applied (#2038)
  - Recreated account cannot log in until server is restarted (#1469)
  - Subaddressing does not work for groups (#475)
  - New LDAP aliases are rejected (#1318). 
  - Validate account and group names (#2209)
- MTA:
  - RCPT TO stage settings improvements (#2217 #394)
  - Relay to IP addresses (#838)
  - Duplicate delivery inverted check
  - SASL challenge responses include invalid `Go ahead` text
- JMAP: 
  - Fix `inMailboxOtherThan` query logic.
  - Fix `hasAttachment` search field (#2778)
- IMAP: 
  - Increment argument max length to `8000` bytes
  - ACL: Add `RIGHTS` capability (#2762)
  - ACL: Fix `ACL SET` permission override.
- WebDAV: 
  - Return `304` `NOT_MODIFIED` on `If-None-Match`
  - Use RFC 2616 instead of RFC 1123 for date formatting
  - Fix ACL container/item mismatch in reports.
  - CalDAV: Allow organized properties to be present in `PUT` requests if they are equal to the existing ones.
  - CalDAV: Enforce cumulative iCalendar instances cap in CalDAV free-busy REPORT handler
- Configuration: Prefix parsing issues (#2495)
- OIDC: JWKS Exposes Symmetric Signing Key
- SQLite: Fix thread pool exhaustion.
- PostgreSQL: Use clean recycling method on connection pool
- Meilisearch: Make `id` sorteable.
- ACME: Fix wrong origin for subdomain updates (#2360)
- Spam filter: Skip invalid messages during training.
- Calendar: Include minutes in localized invite templates (#2828)
- HTTP: Fix `204` CORS preflight responses

## [0.15.5] - 2026-02-14

If you are upgrading from v0.14.x and below, this version includes **multiple breaking changes**. Please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_15.md) for more information on how to upgrade from previous versions.
If you are upgrading from v0.15.x, replace the binary and update the webadmin.

## Added

## Changed

## Fixed
- IMAP/JMAP: OOM when `mail-parser` returns cyclical MIME structures [CVE-2026-26312](https://github.com/stalwartlabs/stalwart/security/advisories/GHSA-jm95-876q-c9gw).
- Tracing: Fix tracing indexing when using separate stores.
- JMAP: Fix `upToId` computation in `*/queryChanges`.
- JMAP: Include createdIds when the property is present.
- JMAP: Respect query arguments in `Email/queryChanges`.
- JMAP: Return the correct container/item change id when there are no changes.

## [0.15.4] - 2026-01-19

If you are upgrading from v0.14.x and below, this version includes **multiple breaking changes**. Please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_15.md) for more information on how to upgrade from previous versions.
If you are upgrading from v0.15.x, replace the binary and update the webadmin.

## Added
- IMAP: Map `HEADER SUBJECT/FROM/TO` searches to `SUBJECT/FROM/TO` queries.
- Sieve: Update spam status on user scripts.

## Changed

## Fixed
- Search: Return all document ids when no filters are provided.
- Search: Filters not applied when a single message is in the account.
- IMAP: Return `ALREADYEXISTS` code when creating existing mailboxes.
- IMAP: Do not return quota resources if no quota is set.
- JMAP/changes: Update `newState` with last changeId if an invalid fromChangeId is provided.
- JMAP/CalendarIdentity: Do not update invalid calendar identities.
- AI API: Include request error details if available.

## [0.15.3] - 2025-12-29

If you are upgrading from v0.14.x and below, this version includes **multiple breaking changes**. Please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_15.md) for more information on how to upgrade from previous versions.
If you are upgrading from v0.15.x, replace the binary and update the webadmin.

## Added
- Polish locale support (contributed by @mrxkp) (#2480)

## Changed

## Fixed
- Meilisearch: Return correct error messages when failing to create indexes (#2574)
- PostgreSQL search: Truncate emails to 650kb for full-text search indexing.
- FoundationDB search: Batch large transactions (#2567).
- Spam filter: Fix training sample size checks
- IMAP: Fix UTF7 encoding with Emojis (contributed by @dojiong) (#2564).

## [0.15.2] - 2025-12-22

If you are upgrading from v0.14.x and below, this version includes **multiple breaking changes**. Please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_15.md) for more information on how to upgrade from previous versions.
If you are upgrading from v0.15.x, replace the binary and update the webadmin.

## Added
- OAuth: Add device authorization endpoint (#2225).

## Changed
- Antispam: Only auto-learn spam from traps or multiple RBL hits.

## Fixed
- mySQL search: Use `MEDIUMTEXT` field type for email body and attachments (#2544).
- PostgreSQL search: Truncate large text fields.
- ElasticSearch: Implement pagination (#2551).
- Antispam: Fix `NO_SPACE_IN_FROM` spam tag detection logic (#2372).
- IMAP: Fix shared folder double nesting (test suite credits to @ochnygosch) (#2358).
- JMAP: Use latest `Received` header in JMAP `Email/import` (credits to @apexskier) (#2374).
- JMAP: Return unsorted search results when the index is not ready (#2544).
- LDAP: Lowercase attribute comparison (credits to @pdf) (#2363).
- CLI: Fix same-host JMAP redirection on non-standard ports (#2271).

## [0.15.1] - 2025-12-17

This version includes **multiple breaking changes**. If you are upgrading from v0.14.x and below, please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_15.md) for more information on how to upgrade from previous versions.

## Added

## Changed

## Fixed
- PostgreSQL: Sanitize search index values (#2533)
- Elasticsearch: Ignore `resource_already_exists_exception` errors when creating indexes (#2535)
- Migrate 0.13.x data (#2534)

## [0.15.0] - 2025-12-16

This version includes **multiple breaking changes**. Please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_15.md) for more information on how to upgrade from previous versions.

## Added
- Linear spam classifier using FTRL-Proximal and feature/cuckoo hashing.
- Meilisearch store backend implementation (#1482).
- PostgreSQL and mySQL native full-text search support.
- Multiple performance improvements and database access optimizations.
- Encryption-at-rest: Spam training privacy setting. 
- Enterprise: Undelete e-mail feature now includes From/Subject/Received information.
- IMAP: Implemented new keywords and mailbox attributes described in [draft-ietf-mailmaint-messageflag-mailboxattribute-13](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-messageflag-mailboxattribute-13)

## Changed
- IMAP: Always return special use flags in responses.

## Fixed
- JMAP: `FileNode/set` fails to delete files (#2485).
- JMAP: Return error when using `blobId` in JSContact and JSCalendar (#2431).
- Directory: Deletion of list or domain issues (#2415).
- MTA: Headers and body stripped from mail delivery subsystem failure notifications (#2344).
- MTA: Hooks only run if sieve script, milter or rewrite is configured (#2317).
- Autodiscover: Endpoint should be case insensitive (#2440).
- Housekeeper: Panic during DST transition (#2366).
- Import/Export: Fix import/export utility (#1882).
- Enterprise: Remove tenant admin permissions when license is invalid.

## [0.14.1] - 2025-10-28

If you are upgrading from v0.13.4 and below, this version includes **breaking changes** to the internal directory, calendar and contacts. Please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_14.md) for more information on how to upgrade from previous versions.

## Added
- Autoconfig for CalDAV, CardDAV and WebDAV (#1937)

## Changed
- HTTP: Remove HTTP STS `preload` directive.

## Fixed
- Directory: Keep OTP Auth and AppPasswords unless the remote directory provides new ones (#2319)
- JMAP: Fix `ContactCard/set` and `CalendarEvent/set` destroy methods (#2308).

## [0.14.0] - 2025-10-22

If you are upgrading from v0.13.4 and below, this version includes **breaking changes** to the internal directory, calendar and contacts. Please read the [upgrading documentation](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING/v0_14.md) for more information on how to upgrade from previous versions.

## Added
- JMAP for Calendars ([draft-ietf-jmap-calendars](https://datatracker.ietf.org/doc/draft-ietf-jmap-calendars/)).
- JMAP for Contacts  ([RFC 9610](https://datatracker.ietf.org/doc/rfc9610/)).
- JMAP for File Storage ([draft-ietf-jmap-filenode](https://datatracker.ietf.org/doc/draft-ietf-jmap-filenode/)).
- JMAP Sharing ([RFC 9670](https://datatracker.ietf.org/doc/rfc9670/))
- CalDAV: support for `supported-calendar-component-set` (#1893)
- i18n: Greek language support (contributed by @infl00p)
- i18n: Swedish language support (contributed by @purung)

## Changed
- **Breaking Database Changes** (migrated automatically on first start):
  - Internal directory schema changed.
  - Calendar and Contacts storage schema changed.
  - Sieve scripts storage schema changed.
  - Push Subscriptions storage schema changed.
- Replaced `sieve.untrusted.limits.max-scripts` and `jmap.push.max-total` with `object-quota.*` settings. 
- Cluster node roles now allow sharding.


## Fixed
- Push Subscription: Clean-up of expired subscriptions and cluster notification of changes (#1248)
- CalDAV: Per-user CalDAV properties (#2058)

## [0.13.4] - 2025-09-30

If you are upgrading from v0.11.x or v0.12.x, this version includes **breaking changes** to the message queue and MTA configuration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added

## Changed
- JMAP: Protocol layer rewrite for zero-copy deserialization and architectural improvements.

## Fixed
- IMAP: Unbounded memory allocation in request parser ([CVE-2025-61600 ](https://github.com/stalwartlabs/stalwart/security/advisories/GHSA-8jqj-qj5p-v5rr)).
- IMAP: Wrong permission checked for GETACL.
- JMAP: References to previous method fail when there are no results (#1507).
- JMAP: Enforce quota checks on `Blob/copy`.
- JMAP: `Mailbox/get` fails without `accountId` argument (#1936).
- JMAP: Do not return `invalidProperties` when email update doesn't contain changes (#1139)
- iTIP: Include date properties in `REPLY` (#2102).
- OIDC: Do not set `username` field if it is the same as the `email` field.
- Telemetry: Fix `calculateMetrics` housekeeper task (#2155).
- Directory: Always use `rsplit` to extract the domain part from email addresses.

## [0.13.3] - 2025-09-10

If you are upgrading from v0.11.x or v0.12.x, this version includes **breaking changes** to the message queue and MTA configuration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- CLI: Health checks (contributed by @Codekloeppler)

## Changed
- WebDAV: Assisted discovery v2

## Fixed
- iTIP: Do not send a REPLY when deleting an event that was not accepted.
- iTIP: Include event details in REPLY messages (#2102).
- iTIP: Add organizer to iMIP replies if missing to deal with MS Exchange 2010 bug.
- OIDC: Do not overwrite locally defined aliases (#2065).
- HTTP: Scan ban should only be triggered by HTTP parse errors.
- HTTP: Skip scanner fail2ban checks when the proxy client IP can't be parsed (#2121).
- JMAP: Do not allow roles to be removed from system mailboxes (#1977).
- JMAP WS: Fix panic when using invalid server url.
- SMTP: Do no send `EHLO` twice when `STARTTLS` is unavailable (#2050).
- IMAP: Allow `ENABLE UTF8` in IMAPrev1.
- IMAP: Include `administer` permission in ACL responses.
- IMAP: Add owner rights to ACL get responses.
- IMAP: Do not auto-train Bayes when moving messages from Junk to Trash.
- IMAP/ManageSieve: Increase maximum quoted argument size (#2039).
- CalDAV: Limit recurrence expansions in calendar reports ([CVE-2025-59045](https://github.com/stalwartlabs/stalwart/security/advisories/GHSA-xv4r-q6gr-6pfg)).
- WebDAV: Do not fix percent encoding on WebDAV FS (#2036).

## [0.13.2] - 2025-07-28

If you are upgrading from v0.11.x or v0.12.x, this version includes **breaking changes** to the message queue and MTA configuration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- ACME: DeSEC cloud DNS provider support (contributed by @Tyr3al).
- ACME: OVH cloud DNS provider support (contributed by @srachner).
- CalDAV Scheduling: Catalan language support (contributed by @jolupa) (#1873).
- MTA: Allow to send e-mails as group, while member of that group (#485).
- OIDC: Allow local access tokens to be used with third-party OIDC backends (#1311 stalwartlabs/webadmin#52).

## Changed
- IMAP: Return `OK` when moving/copying non-existent messages (#670).
- IMAP: Copy flags when copying/moving messages between accounts.

## Fixed
- MTA: Do not convert e-mail local parts to lowercase (#1916).
- Sieve: `fileinto` should override spam filter (#1917).
- JMAP: Incorrect `accountId` used in email set and import methods (#1777).
- WebDAV: Always return `MULTISTATUS` when calendar-query yields no results.
- LDAP: Only set account name if not returned in LDAP query (#1471).
- Enterprise: Invalidate logo cache when changes are made (#1856).
- Enterprise: Fix tenant quota update API.

## [0.13.1] - 2025-07-16

If you are upgrading from v0.11.x or v0.12.x, this version includes **breaking changes** to the message queue and MTA configuration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- ACME: DigitalOcean cloud DNS provider support (#1667).

## Changed

## Fixed
- Migration: Old queue events not deleted causing high CPU usage in some deployments (#1833).
- MTA: `mta-sts` setting parsing issue (#1830).
- JMAP: `sortOrder` should not be null (#1831).
- Allow invalid TOML when parsing database settings (#1822).

## [0.13.0] - 2025-07-15

If you are upgrading from v0.11.x or v0.12.x, this version includes **breaking changes** to the message queue and MTA configuration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- MTA queue enhancements (#1246 #1035 #457).
- Danish locale support (contributed by @Fadil2k) (#1772).
- DKIM support for `stalwart-cli` (contributed by @rmsc) (#1804).

## Changed
- Invalidate access token caches in a cluster using pub/sub (#1741).
- Allow updating secrets for all directory types.

## Fixed
- WebDAV: Return all shared resources in `calendar-home-set` and `addressbook-home-set` (#1796).
- WebDAV ACL: Fix write permission and `multiget` reports (#1768).
- CalDAV Scheduling: Include `DTSTART`/`DTEND` properties in iMIP `CANCEL` messages (#1775).
- HTTP: Do not include `WWW-Authenticate` headers in API responses (#1795).
- API: Allow API keys to be used with external directories (#1815).
- IMAP: Fix issue creating subfolders under INBOX for group shared folder (#1817).
- IMAP: Custom Name for Shared Folders ignored (#1620).
- LDAP: `local` placeholder should return username when its not an email address (#1784).

## [0.12.5] - 2025-06-25

If you are upgrading from v0.11.x, this version includes **breaking changes** to the database layout and requires a migration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- Calendar Scheduling Extensions to CalDAV - RFC6368 (#1514)
- Calendar E-Mail Notifications (#1514)
- Limited i18n support for calendaring events.
- Assisted CalDAV/CardDAV shared resource discovery (#1691).

## Changed
- JMAP: Allow unauthenticated access to JMAP session object.

## Fixed
- WebDAV: Return NOTFOUND error instead of MULTISTATUS on empty PROPFIND responses (#1657).
- WebDAV: Update account name when refreshing DAV caches (#1694).
- JMAP: Do not include email address in identity names (#1688).
- IMAP: Normalize `INBOX` name when creating/renaming folders (#1636).
- LDAP: Request `secret-changed` attribute in LDAP queries (#1409).
- Branding: Unable to change logos (#1652).
- Antispam: Skip `card-is-ham` override when sender does not pass DMARC (#1648).
- FoundationDB: Renew old/expired FDB read transactions after the `1007` error code is received rather than estimating expiration time.

## [0.12.4] - 2025-06-03

If you are upgrading from v0.11.x, this version includes **breaking changes** to the database layout and requires a migration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- LDAP authentication enhancements (#1269 #1471 #795 #1496).
- MTA: Return Queue IDs during message acceptance (#927).

## Changed
- LDAP: `bind.auth.enable` is now `bind.auth.method`, read the updated [LDAP documentation](https://stalw.art/docs/auth/backend/ldap) for more information.

## Fixed
- DNS: `hickory-resolver` bug hitting 100% CPU usage when resolving DNSSEC records.
- IMAP: Return the message UID in the destination mailbox if the message already exists (#1201).
- MTA: TLS reports being issued for sent TLS reports (infinite loop) (#1301).
- WebDAV: Return `CTag` on `/dav/cal/account` resources to force iOS synchronize.
- CardDAV: Strict vCard parsing (#1607).
- WebDAV: Dead property updates (#1611).
- WebDAV: Use last change id in `CTag`.

## [0.12.3] - 2025-05-30

If you are upgrading from v0.11.x, this version includes **breaking changes** to the database layout and requires a migration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- Store vanished IMAP UIDs and WebDAV paths in the changelog.

## Changed

## Fixed
- XML `CDATA` injection (credits to @andreymal for the report).
- Macro references are replaced with their content when writing config file (#1595).
- Double nested CalDAV and CardDAV property tags (#1591).
- Allow empty properties in PROPPATCH requests (#1580).

## [0.12.2] - 2025-05-27

If you are upgrading from v0.11.x, this version includes **breaking changes** to the database layout and requires a migration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added
- CardDAV: Legacy vCard 2.1 and 3.0 serialization support.
- WebDAV: Add SRV Records to help DAV autodiscovery (closes #1565).

## Changed

## Fixed
- Report list attempts to deserialize empty values (#1562)
- Refresh expired FoundationDB transactions while retrieving large blobs (#1555).

## [0.12.1] - 2025-05-26

If you are upgrading from v0.11.x, this version includes **breaking changes** to the database layout and requires a migration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

## Added

## Changed

## Fixed
- Migration tool to generate the correct next id (#1561).
- Failed to parse setting dav.lock.max-timeout (closes #1559).
- Failed to build OpenTelemetry span exporter: no http client specified (#1571).

## [0.12.0] - 2025-05-26

This version includes **breaking changes** to the database layout and requires a migration. Please read the [UPGRADING.md](https://github.com/stalwartlabs/stalwart/blob/main/UPGRADING.md) file for more information on how to upgrade from previous versions.

### Added
- [Collaboration](https://stalw.art/docs/collaboration/overview) features including [Calendars over CalDAV](https://stalw.art/docs/http/calendar/), [Contacts over CardDAV](https://stalw.art/docs/http/contact/) and [File Storage over WebDAV](https://stalw.art/docs/http/file-storage/).
- Peer-to-peer [cluster coordination](https://stalw.art/docs/cluster/coordination/overview) or with Apache Kafka, Redpanda, NATS or Redis.
- Incremental caching of emails, calendars, contacts and file metadata.
- Zero-copy deserialization.
- Train spam messages as ham when the sender is in the user's address book.  
- `XOAUTH2` SASL mechanism support (#1194 #1369).
- Support for RFC9698, the `JMAPACCESS` Extension for IMAP.
- Search index for accounts and other principals (#1368).
- Add `description` property to OIDC ID token (#1234).

### Changed
- Deprecated gossip protocol in favor of the new [coordinator](https://stalw.art/docs/cluster/coordination/overview) options.
- Renamed Git repository from `stalwartlabs/mail-server` to `stalwartlabs/stalwart` and the Docker image from `stalwartlabs/mail-server` to `stalwartlabs/stalwart`.
- Renamed multiple settings:
  - `server.http.*` to `http.*`.
  - `jmap.folders.*` to `email.folders.*`.
  - `jmap.account.purge.frequency` to `account.purge.frequency`.
  - `jmap.email.auto-expunge` to `email.auto-expunge`.
  - `jmap.protocol.changes.max-history` to `changes.max-history`.
  - `storage.encryption.*` to `email.encryption.*`.
- Deprecated `lookup.default.*` settings in favor of `server.hostname` and `report.domain`. v0.11 and before supported both, v0.12 will only support the new settings.

### Fixed
- Allow undiscovered UIDs to be used in IMAP `COPY`/`MOVE` operations (#1201).
- Refuse loopback SMTP delivery (#1377).
- Hide the current server version (#1435).
- Use the newest `X-Spam-Status` Header (#1308).
- MySQL Driver error: Transactions couldn't be nested (#1271).
- Spawn a delivery thread for `EmailSubmission/set` requests (#1540).
- ACME: Don't restrict challenge types (#1522).
- Autoconfig: return `%EMAILADDRESS%` if no e-mail address is provided (#1537).

## [0.11.8] - 2025-04-30

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added

### Changed

### Fixed
- Allow undiscovered UIDs to be used in `COPY`/`MOVE` operations (#1201).

## [0.11.7] - 2025-03-23

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- LDAP attribute to indicate password change (#1156).

### Changed
- Lazy DKIM key parsing (#1211).
- Enable `edns0` for system resolver by default (#1282).
- Bump FoundationDB to `7.3`.

### Fixed
- Fix incorrect `UIDNEXT` when mailbox is empty (#1201).
- Sender variable not set when evaluating `must-match-sender` (#1294).
- Do not panic when mailboxId is not found (#1293).
- Prioritize local over span keys when serializing webhook payloads (#1250).
- Allow TLS name mismatch as per RFC7671 Section 5.1.
- Try with implicit MX when no MX records are found.
- SQL `secrets` directory query.

## [0.11.5] - 2025-02-01

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added

### Changed
- Open source third party OIDC support.

### Fixed
- Case insensitive flag parsing (#1138).
- BCC not removed from JMAP EmailSubmissions (#618).
- Group pipelined IMAP FETCH and STATUS operations (#1096).

## [0.11.4] - 2025-01-29

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- RFC 9208 - IMAP QUOTA Extension (#484).

### Changed
- `session.throttle.*` is now `queue.limiter.inbound.*`.
- `queue.throttle.*` is now `queue.limiter.outbound.*`.
- Changed DNSBL error level to debug (#1107).

### Fixed
- Creating a mailbox in a shared folder results in wrong hierarchy (#1128).
- IMAP LIST-STATUS (RFC 5819) returns items in wrong order (#1129).
- Avoid non-RFC SMTP status codes (#1109).
- Do not DNSBL check invalid domains (#1107).
- Sieve message flag parser (#1059).
- Sieve script import case insensitivity (#962).
- `mailto:` parsing in HTMLs.

## [0.11.2] - 2025-01-17

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Automatic revoking of access tokens when secrets, permissions, ACLs or group memberships change (#649).
- Increased concurrency for local message delivery (configurable via `queue.threads.local`).
- Cluster node roles.
- `config_get` expression function.

### Changed
- `queue.outbound.concurrency` is now `queue.threads.remote`.
- `lookup.default.hostname` is now `server.hostname`.
- `lookup.default.domain` is now `report.domain`.

### Fixed
- Distributed locking issues in non-Redis stores (#1066).
- S3 incorrect backoff wait time after failures.
- Panic parsing broken HTMLs.
- Update CLI response serializer to v0.11.x (#1082).
- Histogram bucket counts (#1079).
- Do not rate limit trusted IPs (#1078).
- Avoid double encrypting PGP parts encoded as plain text (#1083).
- Return empty SASL challenge rather than "" (#1064).

## [0.11.0] - 2025-01-06

This version includes breaking changes to the configuration file, please read [UPGRADING.md](UPGRADING.md) for details.
To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Spam filter rewritten in Rust for a significant performance improvement.
- Multiple spam filter improvements (#947) such as training spam/ham when moving between inbox and spam folders (#819).
- Improved distributed locking and handling of large distributed SMTP queues.
- ASN and GeoIP lookups.
- Bulk operations REST endpoints (#925).
- Faster S3-FIFO caching.
- Support adding the `Delivered-To` header (#916).
- Semver compatibility checks when upgrading (#844).
- Sharded In-Memory Store.

### Changed
- Removed authentication rate limit (no longer necessary since there is fail2ban).
- Pipes have been deprecated in favor of MTA hooks.

### Fixed
- OpenPGP EOF error (#1024).
- Convert emails obtained from external directories to lowercase (#1004).
- LDAP: Support both name and email fields to be mapped to the same attribute.
- Admin role can't be assigned if an account with the same name exists.
- Fix macro detection in DNS record generation (#978).
- Use host FQDN in install script (#1003).

## [0.10.7] - 2024-12-04

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Delivery and DMARC Troubleshooting (#420).
- Support for external email addresses on mailing lists (#152).
- Azure blob storage support.

### Changed

### Fixed
- Some mails can't be moved out of the junk folder (#670).
- Out of bound index error on Sieve script (#941).
- Missing `User-Agent` header for ACME (#937).
- UTF8 support in IMAP4rev1 (#948).
- Account alias owner leak on autodiscover.
- Include all events in OTEL traces + Include spanId in webhooks.
- Implement `todo!()` causing panic on concurrency and rate limits.
- Mark SQL store as active if used as a telemetry store.
- Discard empty form submissions.

## [0.10.6] - 2024-11-07

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Enterprise license automatic renewals before expiration (disabled by default).
- Allow to LDAP search using bind dn instead of auth bind connection when bind auth is enabled (#873)

### Changed

### Fixed
- Include `preferred_username` and `email` in OIDC `id_token`.
- Verify roles and permissions when creating or modifying accounts (#874)

## [0.10.5] - 2024-10-15

To upgrade replace the `stalwart-mail` binary. 

### Added
- Data store CLI.

### Changed

### Fixed
- Tokenizer performance issue (#863)
- Incorrect AI model endpoint setting.

## [0.10.4] - 2024-10-08

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin. 

### Added
- Detect and ban port scanners as well as other forms of abuse (#820).
- ACME External Account Binding support (#379).

### Changed
- The settings `server.fail2ban.*` have been moved to `server.auto-ban.*`.
- The event `security.brute-force-ban` is now `security.abuse-ban`.

### Fixed
- Do not send SPF failures reports to local domains.
- Allow `nonce` in OAuth code requests.
- Warn when there are errors migrating domains rather than aborting migration.

## [0.10.3] - 2024-10-07

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin. Enterprise users wishing to use the new LLM-powered spam filter should also upgrade the spam filter rules.

### Added
- AI-powered Spam filtering and Sieve scripting (Enterprise feature).

### Changed
- The untrusted Sieve interpreter now has the `vnd.stalwart.expressions` extension enabled by default. This allows Sieve users to use the `eval` function to evaluate expressions in their scripts. If you would like to disable this extension, you can do so by adding `vnd.stalwart.expressions` to `sieve.untrusted.disabled-capabilities`.

### Fixed
- S3-compatible backends: Retry on `5xx` errors.
- OIDC: Include `nonce` parameter in `id_token` response.

## [0.10.2] - 2024-10-02

To upgrade first upgrade the webadmin and then replace the `stalwart-mail` binary. If you read these instructions too late, you can upgrade to the latest web-admin using `curl -k -u admin:yourpass https://yourserver/api/update/webadmin`.

### Added
- OpenID Connect server (#298).
- OpenID Connect backend support (Enterprise feature).
- OpenID Connect Dynamic Client Registration (#4)
- OAuth 2.0 Dynamic Client Registration Protocol ([RFC7591](https://datatracker.ietf.org/doc/html/rfc7591)) (#136)
- OAuth 2.0 Token Introspection ([RFC7662](https://datatracker.ietf.org/doc/html/rfc7662)).
- Contact form submission handling.
- `webadmin.path` setting to override unpack directory (#792).

### Changed

### Fixed
- Missing `LIST-STATUS` from RFC5819 in IMAP capability responses (#816).
- Do not allow tenant domains to be deleted if they have members (#812).
- Tenant principal limits (#810).

## [0.10.1] - 2024-09-26

To upgrade replace the `stalwart-mail` binary.

### Added
- `OAUTHBEARER` SASL support in all services (#627).

### Changed

### Fixed
- Fixed `migrate_directory` range scan (#784).

## [0.10.0] - 2024-09-21

This version includes breaking changes to how accounts are stored. Please read [UPGRADING.md](UPGRADING.md) for details.

### Added
- Multi-tenancy (Enterprise feature).
- Branding (Enterprise feature).
- Roles and permissions.
- Full-text search re-indexing.
- Partial database backups (#497).

### Changed

### Fixed
- IMAP `IDLE` support for command pipelining, aka the Apple Mail iOS 18 bug (#765).
- Case insensitive INBOX `fileinto` (#763).
- Properly decode undelete account name (#761).

## [0.9.4] - 2024-09-09

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Support for global Sieve scripts that can be used by users to filter their incoming mail.
- Allow localhost to override HTTP access controls to prevent lockouts.

### Changed
- Sieve runtime error default log level is now `debug`.

### Fixed
- Ignore INBOX case on Sieve's `fileinto` (#725)
- Local keys parsing and retrieval issues.
- Lookup reload does not include database settings.
- Account count is incorrect.

## [0.9.3] - 2024-08-29

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Dashboard (Enterprise feature)
- Alerts (Enterprise feature)
- SYN Flood (session "loitering") attack protection (#482)
- Mailbox brute force protection (#688)
- Mail from is allowed (`session.mail.is-allowed`) expression (#609)

### Changed
- `authentication.fail2ban` setting renamed to `server.fail2ban.authentication`.
- Added elapsed times to message filtering events.

### Fixed
- Include queueId in MTA Hooks (#708)
- Do not insert empty keywords in FTS index.

## [0.9.2] - 2024-08-21

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Message delivery history (Enterprise feature)
- Live tracing and logging (Enterprise feature)
- SQL Read Replicas (Enterprise feature)
- Distributed S3 Blob Store (Enterprise feature)

### Changed

### Fixed
- Autodiscover request parser issues.
- Do not create tables when using SQL as an external directory (fixes #291)
- Do not hardcode logger id (fixes #348)
- Include `Forwarded-For IP` address in `http.request-url` event (fixes #682)

## [0.9.1] - 2024-08-08

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Metrics support (closes #478)
  - OpenTelemetry Push Exporter
  - Prometheus Pull Exporter (closes #275)
- HTTP endpoint access controls (closes #266 #329 #542)
- Add `options` setting to PostgreSQL driver (closes #662)
- Add `isActive` property to defaults on Sieve/get JMAP method (closes #624)

### Changed
- Perform `must-match-sender` checks after sender rewriting (closes #394)
- Only perform email ingest duplicate check on the target mailbox (closes #632)

### Fixed
- Properly parse `Forwarded` and `X-Forwarded-For` headers (fixes #669)
- Resolve DKIM macros when generating DNS records (fixes #666)
- Fixed `is_local_domain` Sieve function (fixes #622)

## [0.9.0] - 2024-08-01

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin. This version includes breaking changes to the Webhooks configuration and produces a slightly different log output, read [UPGRADING.md](UPGRADING.md) for details.

### Added
- Improved and faster tracing and logging.
- Customizable event logging levels.

### Changed

### Fixed
- ManageSieve: Return capabilities after successful `STARTTLS`
- Do not provide `{auth_authen}` Milter macro unless the user is authenticated

## [0.8.5] - 2024-07-07

To upgrade replace the `stalwart-mail` binary.

### Added
- Restore deleted e-mails (Enterprise Edition only)
- Kubernetes (K8S) livenessProbe and readinessProbe endpoints.

### Changed
- Avoid sending reports for DMARC/delivery reports (#173)

### Fixed
- Refresh old FoundationDB read transactions (#520)
- Subscribing shared mailboxes doesn't work (#251)

## [0.8.4] - 2024-07-03

To upgrade replace the `stalwart-mail` binary.

### Added

### Changed

### Fixed
- Fix TOTP validation order.
- Increase Jemalloc page size on armv7 builds.

## [0.8.3] - 2024-07-01

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin.

### Added
- Two-factor authentication with Time-based One-Time Passwords (#436)
- Application passwords (#479).
- Option to disable user accounts.

### Changed
- DANE success on EndEntity match regardless of TrustAnchor validation.

### Fixed
- Fix ManageSieve GETSCRIPT response: Add missing CRLF (#563)
- Do not return CAPABILITIES after ManageSieve AUTH=PLAIN SASL exchange (#548)
- POP3 QUIT must write a response (#568)

## [0.8.2] - 2024-06-22

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin and spam filter versions.

### Added
- Webhooks support (#480)
- MTA Hooks (like milter but over HTTP)
- Manually train and test spam classifier (#473 #264 #257 #471)
- Allow configuring default mailbox names, roles and subscriptions (#125 #290 #458 #498)
- Include `robots.txt` (#542)

### Changed
- Milter support on all SMTP stages (#183)
- Do not announce `STARTTLS` if the listener does not support it.

### Fixed
- Incoming reports stored in the wrong subspace (#543)
- Return `OK` after a successful ManageSieve SASL authentication flow (#187)
- Case-insensitive search in settings API (#487)
- Fix `session.rcpt.script` default variable name (#502)

## [0.8.1] - 2024-05-23

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin and spam filter versions.

### Added
- POP3 support.
- DKIM signature length exploit protection.
- Faster email deletion.
- Junk/Trash folder auto-expunge and changelog auto-expiry (#403)
- IP allowlists.
- HTTP Strict Transport Security option.
- Add TLS Reporting DNS entry (#464).

### Changed
- Use separate account for master user.
- Include server hostname in SMTP greetings (#448).

### Fixed
- IP addresses trigger `R_SUSPICIOUS_URL` false positive (#461 #419).
- JMAP identities should not return null signatures.
- Include authentication headers and check queue quotas on Sieve message forwards.
- ARC seal using just one signature.
- Remove technical subdomains from MTA-STS policies and TLS records (#429).

## [0.8.0] - 2024-05-13

This version uses a different database layout which is incompatible with previous versions. Please read the [UPGRADING.md](UPGRADING.md) file for more information on how to upgrade from previous versions.

### Added
- Clustering support with node auto-discovery and partition-tolerant failure detection.
- Autoconfig and MS Autodiscover support (#336)
- New variables `retry_num`, `notify_num`, `last_error` add `last_status` available in queue expressions.
- Performance improvements, in particular for FoundationDB.
- Improved full-text indexing with lower disk space usage.
- MTA-STS policy management.
- TLSA Records generation for DANE (#397)
- Queued message visualization from the web-admin.
- Master user support.

### Changed
- Make `certificate.*` local keys by default.
- Removed `server.run-as.*` settings.
- Add Microsoft Office Macro types to bad mime types (#391)

### Fixed
- mySQL TLS support (#415)
- Resolve file macros after dropping root privileges.
- Updated order of SPF Records (#395).
- Avoid duplicate accountIds when using case insensitive external directories (#399)
- `authenticated_as` variable not usable for must-match-sender (#372)
- Remove `StandardOutput`, `StandardError` in service (#390)
- SMTP `AUTH=LOGIN` compatibility issues with Microsoft Outlook (#400)

## [0.7.3] - 2024-05-01

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin version.

### Added
- Full database export and import functionality
- Add --help and --version command line arguments (#365)
- Allow catch-all addresses when validating must match sender

### Changed
- Add `groupOfUniqueNames` to the list of LDAP object classes

### Fixed
- Trim spaces in DNS-01 ACME secrets (#382)
- Allow only one journald tracer (#375)
- `authenticated_as` variable not usable for must-match-sender (#372)
- Fixed `BOGUS_ENCRYPTED_AND_TEXT` spam filter rule
- Fixed parsing of IPv6 DNS server addresses

## [0.7.2] - 2024-04-17

To upgrade replace the `stalwart-mail` binary and then upgrade to the latest web-admin version.

### Added
- Support for `DNS-01` and `HTTP-01` ACME challenges (#226)
- Configurable external resources (#355)

### Changed

### Fixed
- Startup failure when Elasticsearch is down/starting up (#334)
- URL decode path elements in REST API.

## [0.7.1] - 2024-04-12

To upgrade replace the `stalwart-mail` binary.

### Added
- Make initial admin password configurable via env (#311)

### Changed
- WebAdmin download URL.

### Fixed
- Remove ASN.1 DER structure from DKIM ED25519 public keys.
- Filter out invalid timestamps on log entries.

## [0.7.0] - 2024-04-09

This version uses a different database layout and introduces multiple breaking changes in the configuration files. Please read the [UPGRADING.md](UPGRADING.md) file for more information on how to upgrade from previous versions.

### Added
- Web-based administration interface.
- REST API for management and configuration.
- Automatic RSA and ED25519 DKIM key generation.
- Support for compressing binaries in the blob store (#227).
- Improved performance accessing IMAP mailboxes with a large number of messages.
- Support for custom DNS resolvers.
- Support for multiple loggers with different levels and outputs.

### Changed

### Fixed
- Store quotas as `u64` rather than `u32`.
- Second IDLE connections disconnects the first one (#280).
- Use relaxed DNS parsing, allowing underscores in DNS labels (#172).
- Escape regexes within `matches()` expressions (#155).
- ManageSieve LOGOUT should reply with `OK` instead of `BYE`.

## [0.6.0] - 2024-02-14

This version introduces breaking changes in the configuration file. Please read the [UPGRADING.md](UPGRADING.md) file for more information on how to upgrade from previous versions.

### Added
- Distributed and fault-tolerant SMTP message queues.
- Distributed rate-limiting and fail2ban.
- Expressions in configuration files.

### Changed

### Fixed
- Do not include `STATUS` in IMAP `NOOP` responses (#234).
- Allow multiple SMTP `HELO` commands.
- Redirect OAuth using a `301` instead of a `307` code.

## [0.5.3] - 2024-01-14

Please read the [UPGRADING.md](UPGRADING.md) file for more information on how to upgrade from previous versions.

### Added
- Built-in [fail2ban](https://stalw.art/docs/server/fail2ban) and IP address/mask blocking (#164).
- CLI: Read URL and credentials from environment variables (#88).
- mySQL driver: Add `max-allowed-packet` setting (#201).

### Changed
- Unified storage settings for all services (read the [UPGRADING.md](UPGRADING.md) for details)

### Fixed
- IMAP retrieval of auto-encrypted emails (#203).
- mySQL driver: Parse `timeout.wait` property as duration (#202).
- `X-Forwarded-For` header on JMAP Rate-Limit does not work (#208).
- Use timeouts in install script (#138).

## [0.5.2] - 2024-01-07

Please read the [UPGRADING.md](UPGRADING.md) file for more information on how to upgrade from previous versions.

### Added
- [ACME](https://stalw.art/docs/server/tls/acme) support for automatic TLS certificate generation and renewal (#160).
- TLS certificate [hot-reloading](https://stalw.art/docs/management/database/maintenance#tls-certificate-reloading).
- [HAProxy protocol](https://stalw.art/docs/server/proxy) support (#36).

### Changed

### Fixed
- IMAP command `SEARCH <seqnum>` is using UIDs rather than sequence numbers.
- IMAP responses to `APPEND` and `EXPUNGE` should include `HIGHESTMODSEQ` when `CONDSTORE` is enabled.

## [0.5.1] - 2024-01-02

### Added
- SMTP smuggling protection: Sanitization of outgoing messages that do not use `CRLF` as line endings.
- SMTP sender validation for authenticated users: Added the `session.auth.must-match-sender` configuration option to enforce that the sender address used in the `MAIL FROM` command matches the authenticated user or any of their associated e-mail addresses.

### Changed

### Fixed
- Invalid DKIM signatures for empty message bodies.
- IMAP command `SEARCH BEFORE` is not properly parsed.
- IMAP command `FETCH` fails to parse single arguments without parentheses.
- IMAP command `ENABLE QRESYNC` should also enable `CONDSTORE` extension.
- IMAP response to `ENABLE` command does not include enabled capabilities list.
- IMAP response to `FETCH ENVELOPE` should not return `NIL` when the `From` header is missing.

## [0.5.0] - 2023-12-27

This version requires a database migration and introduces breaking changes in the configuration file. Please read the [UPGRADING.md](UPGRADING.md) file for more information.

### Added
- Performance enhancements:
  - Messages are parsed only once and their offsets stored in the database, which avoids having to parse them on every `FETCH` request.
  - Background full-text indexing.
  - Optimization of database access functions.
- Storage layer improvements:
  - In addition to `FoundationDB` and `SQLite`, now it is also possible to use `RocksDB`, `PostgreSQL` and `mySQL` as a storage backend.
  - Blobs can now be stored in any of the supported data stores, it is no longer limited to the file system or S3/MinIO. 
  - Full-text searching con now be done internally or delegated to `ElasticSearch`.
  - Spam databases can now be stored in any of the supported data stores or `Redis`. It is no longer necessary to have an SQL server to use the spam filter.
- Internal directory: 
  - User account, groups and mailing lists can now be managed directly from Stalwart without the need of an external LDAP or SQL directory.
  - HTTP API to manage users, groups, domains and mailing lists.
- IMAP4rev1 `Recent` flag support, which improves compatibility with old IMAP clients.
- LDAP bind authentication, to support some LDAP servers such as `lldap` which do not expose the userPassword attribute.
- Messages marked a spam by the spam filter can now be automatically moved to the account's `Junk Mail` folder.
- Automatic creation of JMAP identities.

### Changed

### Fixed
- Spamhaus DNSBL return codes.
- CLI tool reports authentication errors rather than a parsing error.

## [0.4.2] - 2023-11-01

### Added
- JMAP for Quotas support ([RFC9425](https://www.rfc-editor.org/rfc/rfc9425.html))
- JMAP Blob Management Extension support ([RFC9404](https://www.rfc-editor.org/rfc/rfc9404.html))
- Spam Filter - Empty header rules.

### Changed

### Fixed
- Daylight savings time support for crontabs.
- JMAP `oldState` doesn’t reflect in `*/changes` (#56)

## [0.4.1] - 2023-10-26

### Added

### Changed

### Fixed
- Dockerfile entrypoint script.
- `bayes_is_balanced` function.

## [0.4.0] - 2023-10-25

This version introduces some breaking changes in the configuration file. Please read the [UPGRADING.md](UPGRADING.md) file for more information.

### Added
- Built-in Spam and Phishing filter.
- Scheduled queries on some directory types.
- In-memory maps and lists containing glob or regex patterns.
- Remote retrieval of in-memory list/maps with fallback mechanisms.
- Macros and support for including files from TOML config files.

### Changed
- `config.toml` is now split in multiple TOML files for better organization.
- **BREAKING:** Configuration key prefix `jmap.sieve` (JMAP Sieve Interpreter) has been renamed to `sieve.untrusted`.
- **BREAKING:** Configuration key prefix `sieve` (SMTP Sieve Interpreter) has been renamed to `sieve.trusted`.

### Fixed

## [0.3.10] - 2023-10-17

### Added
- Option to allow invalid certificates on outbound SMTP connections.
- Option to disable ansi colors on `stdout`.

### Changed
- SMTP reject messages are now logged as `info` rather than `debug`.

### Fixed

## [0.3.9] - 2023-10-07

### Added
- Support for reading environment variables from the configuration file using the `!ENV_VAR_NAME` special keyword.
- Option to disable ANSI color codes in logs.

### Changed
- Querying directories from a Sieve script is now done using the `query()` method from `eval`. Your scripts will need to be updated, please refer to the [new syntax](https://stalw.art/docs/smtp/filter/sieve#directory-queries).

### Fixed
- IPrev lookups of IPv4 mapped to IPv6 addresses.

## [0.3.8] - 2023-09-19

### Added
- Journal logging support
- IMAP support for UTF8 APPEND

### Changed
- Replaced `rpgp` with `sequoia-pgp` due to rpgp bug.

### Fixed
- Fix: IMAP folders that contain a & can't be used (#90) 
- Fix: Ignore empty lines in IMAP requests

## [0.3.7] - 2023-09-05

### Added
- Option to disable IMAP All Messages folder (#68).
- Option to allow unencrypted SMTP AUTH (#72)
- Support for `rcpt-domain` key in `rcpt.relay` SMTP rule evaluation.

### Changed
 
### Fixed
- SMTP strategy `Ipv6thenIpv4` returns only IPv6 addresses (#70)
- Invalid IMAP `FETCH` responses for non-UTF-8 messages (#70)
- Allow `STATUS` and `ACL` IMAP operations on virtual mailboxes.
- IMAP `SELECT QRESYNC` without specifying a UID causes panic (#67)
- Milter `DATA` command is sent after headers which causes ClamAV to hang.
- Sieve `redirect` of unmodified messages does not work.

## [0.3.6] - 2023-08-29

### Added
- Arithmetic and logical expression evaluation in Sieve scripts.
- Support for storing query results in Sieve variables.
- Results of SPF, DKIM, ARC, DMARC and IPREV checks available as environment variables in Sieve scripts.
- Configurable protocol flags for Milter filters.
- Fall-back to plain text when `STARTTLS` fails and `starttls` is set to `optional`.

### Changed
 
### Fixed
- Do not panic when `hash = 0` in reports. (#60)
- JMAP Session resource returns `EmailSubmission` capabilities using arrays rather than objects.
- ManageSieve `PUTSCRIPT` should replace existing scripts.

## [0.3.5] - 2023-08-18

### Added
- TCP listener option `nodelay`.
 
### Changed
 
### Fixed
- SMTP: Allow disabling `STARTTLS`.
- JMAP: Support for `OPTIONS` HTTP method.

## [0.3.4] - 2023-08-09

### Added
- JMAP: Support for setting custom HTTP response headers (#52)
 
### Changed
 
### Fixed
- SMTP: Missing envelope keys in rewrite rules (#25) 
- SMTP: Remove CRLF from Milter headers
- JMAP/IMAP: Successful authentication requests should not count when rate limiting
- IMAP: Case insensitive Inbox selection
- IMAP: Automatically create Inbox for group accounts

## [0.3.3] - 2023-08-02

### Added
- Encryption at rest with **S/MIME** or **OpenPGP**.
- Support for referencing context variables from dynamic values.
 
### Changed
 
### Fixed
- Support for PKCS8v1 ED25519 keys (#20).
- Automatic retry for import/export blob downloads (#14)

## [0.3.2] - 2023-07-28

### Added
- Sender and recipient address rewriting using regular expressions and sieve scripts.
- Subaddressing and catch-all addresses using regular expressions (#10).
- Dynamic variables in SMTP rules.
 
### Changed
- Added CLI to Docker container (#19).
 
### Fixed
- Workaround for a bug in `sqlx` that caused SQL time-outs (#15).
- Support for ED25519 certificates in PEM files (#20). 
- Better handling of concurrent IMAP UID map modifications (#17).
- LDAP domain lookups from SMTP rules.

## [0.3.1] - 2023-07-22

### Added
- Milter filter support.
- Match IP address type using /0 mask (#16).
 
### Changed
 
### Fixed
- Support for OpenLDAP password hashing schemes between curly brackets (#8). 
- Add CA certificates to Docker runtime (#5).

## [0.3.0] - 2023-07-16

### Added
- **LDAP** and **SQL** authentication.
- **subaddressing** and **catch-all** addresses.
- **S3-compatible** storage.

### Changed
- Merged the `stalwart-jmap`, `stalwart-imap` and `stalwart-smtp` repositories into
  `stalwart-mail`.
- Removed clustering module and replaced it with a **FoundationDB** backend option.
- Integrated Stalwart SMTP into Stalwart JMAP.
- Rewritten JMAP protocol parser.
- Rewritten store backend.
- Rewritten IMAP server to have direct access to the message store (no more IMAP proxy).
- Replaced `actix` with `hyper`.
 
### Fixed

