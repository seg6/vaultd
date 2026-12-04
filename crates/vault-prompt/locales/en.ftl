# Every word the prompt shows, in English. A translation is a copy of this
# file named after its language (de.ftl, pt-BR.ftl), listed in src/text.rs.
# Messages a translation leaves out are shown in English.
#
# The format is Fluent: https://projectfluent.org/fluent/guide/

app-title = Vault
window-unlock = Unlock the vault
window-access = Allow access to the vault

# The label of the password field, read out by screen readers.
password = Vault password
cancel = Cancel
deny = Deny
allow = Allow
unlock = Unlock
checking = Checking…
wrong-password = Incorrect password.
# Heading above the choice of how long access lasts.
how-long = Allow

title-unlock = Unlock the vault
# $name is the program, $what one of the ops-* messages below.
title-access =
    { $count ->
        [one] { $name } wants to { $what } a secret
       *[other] { $name } wants to { $what } { $count } secrets
    }
# The program wants a signature made with an SSH key. $user is the name
# it logs in with on the other machine; $namespace says what kind of
# thing is signed, such as "git".
title-key-login = { $name } wants to log in as { $user } with an SSH key
title-key-signature = { $name } wants to sign for { $namespace } with an SSH key
title-key-other = { $name } wants to sign something with an SSH key
ops-none = use
ops-read = read
ops-write = change
ops-delete = delete
ops-read-write = read and change
ops-read-delete = read and delete
ops-write-delete = change and delete
ops-read-write-delete = read, change and delete

unlock-reason = { $name } asked for a secret, and the vault is locked.
unidentified = An unidentified process

# Rows for secrets that are not listed by name.
unnamed-hidden =
    { $count ->
        [one] One secret, name hidden from this program
       *[other] { $count } secrets, names hidden from this program
    }
unnamed-locked =
    { $count ->
        [one] One secret, hidden while the vault is locked
       *[other] { $count } secrets, hidden while the vault is locked
    }
unnamed-more =
    { $count ->
        [one] and one more
       *[other] and { $count } more
    }

# What is known about the program. The parts are joined with a middle dot.
from-package = Package { $name }
from-system = System program outside any package
from-sandbox = Sandboxed app { $name }
from-user-binary = From your own files
from-interpreter = Script runner
from-opaque = Not identified
started-by = started by { $parent }
asked-through = asked through { $relayer }

caution-sandboxed = This name comes from the app’s sandbox and is not verified. A program outside a sandbox can create one with the same name.
caution-user-binary = This program was not installed by the system, and anything running as you can replace it. Access ends if the file changes.
caution-interpreter = This name identifies the script runner, not the script it is running. Access is limited to this one running process.
caution-opaque = This process could not be identified. Access can only be given for this one request.

# How long access lasts: in full, for screen readers, and short, for buttons.
lifetime-once = Allow this time only
lifetime-process = Allow until this program exits
lifetime-session = Allow until the vault is locked
lifetime-persistent = Always allow, until revoked
short-once = Once
short-process = While it runs
short-session = Until locked
short-persistent = Always

throttled-moment = Too many wrong passwords. Wait a moment.
throttled = Too many wrong passwords. Try again in { $seconds } seconds.
closes-in = This request closes in { $seconds } s
