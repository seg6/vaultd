# Every word the prompt shows, in English. A translation is a copy of this
# file named after its language (de.ftl, pt-BR.ftl), listed in src/text.rs.
# Messages a translation leaves out are shown in English.
#
# The format is Fluent: https://projectfluent.org/fluent/guide/

app-title = vaultd
window-unlock = Unlock the store
window-access = Allow access to the store

# The label of the password field, read out by screen readers and shown in
# the empty field.
password = Store password
cancel = Cancel
deny = Deny
allow = Allow
unlock = Unlock
checking = Checking…
wrong-password = Wrong password.

# Security keys. The store may take a key instead of the password, or as
# well as it.
key-fallback = Key verification failed. Enter your store password.
use-key = Use security key
use-password = Use password
# The label of the field a key's PIN goes in.
pin = Security key PIN
# Where the password field would be, while the key waits: the touch is
# the answer, with no button to choose first.
key-touch = Use your security key to allow
key-touch-unlock = Use your security key to unlock
key-insert = Connect a security key
key-hardware = Use your security key
key-multiple = Choose a security key
key-phone = Approve in nod
key-face = Use Face ID in nod
key-touch-id = Use Touch ID in nod
key-fingerprint = Use your fingerprint
key-needed = The store is open. This needs your security key as well.
key-pin = Enter the key's PIN.
# The key is waiting again after these.
key-no-match = Verification failed. Try again.
key-not-enrolled = That key is not one of the store's. Try another.

# The heading. For a request about one item it is the item's label and
# needs no message. For several, or for items without a name here:
heading-unlock = Unlock the store
heading-items =
    { $count ->
        [one] One item
       *[other] { $count } items
    }
# The store is locked, so the items have no names to show yet.
heading-locked =
    { $count ->
        [one] An item in the store
       *[other] { $count } items in the store
    }

# The line under the heading: who asks, and for what. $name is the program,
# $what one of the ops-* messages below.
asks-unlock = { $name } needs the store to be unlocked
asks-access =
    { $count ->
        [one] { $name } wants to { $what } it
       *[other] { $name } wants to { $what } them
    }
# The program wants a signature made with an SSH key, the one in the
# heading. $user is the name it logs in with on the other machine;
# $namespace says what kind of thing is signed, such as "git".
asks-key-login = { $name } wants to log in as { $user } with it
asks-key-signature = { $name } wants to sign for { $namespace } with it
asks-key-other = { $name } wants to sign something with it
ops-none = use
ops-read = read
ops-write = change
ops-delete = delete
ops-read-write = read and change
ops-read-delete = read and delete
ops-write-delete = change and delete
ops-read-write-delete = read, change and delete

# Said once, under the line, when the request finds the store locked.
locked-note = Store locked. The store password also unlocks it.

# The name used for a process nothing is known about. $pid is its process id.
unidentified = Process { $pid }

# Rows for items that are not listed by name.
unnamed-hidden =
    { $count ->
        [one] Name hidden from this program
       *[other] Names hidden from this program
    }
unnamed-more =
    { $count ->
        [one] and one more
       *[other] and { $count } more
    }

# The labels of the rows in the box of details about the request.
detail-program = Program
detail-started-by = Started by
# Another program created the items asked for.
detail-created-by = Created by
detail-collection = Collection
# A program that asked on behalf of the one in the Program row.
detail-relayed-by = Relayed by
# The Program row for a process whose executable could not be read.
program-unknown = process { $pid }, executable not readable

# Said about the program when its name alone proves little. $name is the
# program. $id is the app id a sandboxed app gives.
caution-sandboxed = { $id } is the app’s own claim, not verified
caution-user-binary = { $name } is not from a package; your programs can replace it
caution-script = Any script { $name } runs gets this
caution-runner = Any program can run { $name }
caution-opaque = Nothing is known about this program

# How long access lasts, in the menu that chooses it.
lifetime-once = Allow this time only
lifetime-process = Allow until this program exits
lifetime-session = Allow until the store is locked
lifetime-persistent = Always allow, until revoked

throttled-moment = Too many wrong passwords. Wait a moment.
throttled =
    { $seconds ->
        [one] Too many wrong passwords. Try again in 1 second.
       *[other] Too many wrong passwords. Try again in { $seconds } seconds.
    }
closes-in =
    { $seconds ->
        [one] This request closes in 1 second
       *[other] This request closes in { $seconds } seconds
    }

## The prompt polkit asks through, when a program wants to do something
## that needs the user's password or security key.

polkit-window = Authenticate
# The heading. polkit's own message, which says what is to happen, is
# the line under it.
polkit-heading = { $name } wants to make changes
polkit-heading-unknown = Authentication required
# Under the heading where pkexec asks: the command itself is in a box below.
# Where a command is too long to show whole: between its first lines and
# its last.
polkit-command-cut = { $count } more characters are not shown here
polkit-password = Password
polkit-password-for = Password for { $user }
polkit-touch = Use your security key to allow
polkit-wrong = That didn’t work. Try again.
polkit-failed = Authentication failed.
detail-sign-in-as = Sign in as
detail-runs = Runs
detail-runs-as = As user
detail-action = Action
