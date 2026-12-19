# Repeater message editing

Use the ¶ button in a message toolbar to show or hide line endings. CRLF is
displayed as `\r\n` and LF as `\n`. The choice is saved in Editor preferences
and shared by request and response viewers. It is off by default. Markers are
visual decorations: copying, downloading, editing, and sending use the message
content without marker text.

Repeater generates HTTP headers with CRLF separators. Raw parsing preserves
the body's line endings, whitespace, and Unicode text. Mixed CRLF/LF content
remains mixed when edited or copied.

An existing Content-Length is updated from the UTF-8 byte count when editing a
structured body or a complete raw message. The send path also recalculates the length,
including for saved requests and direct API calls. Empty bodies use zero when
a Content-Length field is present. The transport supplies the header when needed
if it is absent from the draft. Transfer-Encoding requests omit the competing
Content-Length field. The actual sent headers are retained in the response's
request exchange.
