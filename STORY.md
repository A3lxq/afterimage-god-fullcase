# Case File 8: The Full Case

Every previous case Latchkey has worked arrived in pieces, one source
at a time, because that's usually all a client thinks to hand over --
whatever happened to be easiest to export that week. This one arrives
differently: a junior responder, two days into the incident and
clearly a little overwhelmed, dumps everything at once. A folder of
files recovered from a dying disk. An application log nobody's read
past the first page. A memory snapshot taken on a hunch, right before
the box got rebuilt. A packet capture that's mostly noise.

Four artifacts. Four different kinds of evidence, in four different
formats, none of which were designed to be read together. That
turns out to be exactly the point.

The disk fragments name a cipher -- a detail that means nothing on its
own. The memory snapshot names an IP address -- also meaningless on
its own; servers talk to hundreds of IPs a day. The log confirms a
connection attempt to that exact address, at an exact second -- still,
on its own, just a blocked connection, the kind that happens dozens
of times a day and gets ignored. Only the packet capture shows what
was actually moving across the wire in that exact second, to that
exact address -- and even then, it's just a block of bytes that
doesn't mean anything until you already know, from somewhere else
entirely, what cipher to run it through.

None of the four pieces solves the case. All four together do.
