### Fixed

- Declining an invitation, on this device or a linked one, no longer downloads its attachments. A decline made on a linked device now records the chat as left at once, even while the departure is not published yet.
- While the newest group of a chat continued through a `ReInit` is a pending invitation, the download queue leaves earlier groups' attachments alone, and accepting it resumes them. New attachments are queued automatically only while the account is a member of the chat, also through `request_automatic_attachment`; the user can still request older ones. Cancelling a leave, or a withdrawn removal, offers the attachments missed meanwhile again.
