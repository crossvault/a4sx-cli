# Grok Bot routine: wake-safe turns

A Grok Bot that runs as a wakeable a4sx cell must start and end every turn like this, whether its wake hook or a
schedule started it:

1. `a4sx cell resume` (first, before anything else): the cell is back on the mesh at once (a fresh token, its record,
   its links) and waits until no message has arrived for 20 s (at most 2 min); it says how many arrived.
2. The Bot's turn: read and answer the waiting messages.
3. `a4sx cell sleep` (last, before the computer is frozen or the turn ends): the cell leaves the mesh cleanly, so
   peers see it asleep at once; their messages then wait with them and trigger the wake hook, instead of being sent
   into a frozen cell and lost.

Never end a turn without `a4sx cell sleep`: a freeze between turns while the cell still looks online swallows the
wakes meant for it (the sender sees "awake", no wake is asked, for up to ~330 s).

Register the hook with `a4sx mesh cell wake set CELL --url URL --secret-file PATH` (the secret file 0600; you confirm
in the browser by typing the cell's name); check it with `a4sx mesh cell wake show CELL` and `a4sx mesh cell wake test CELL`.
