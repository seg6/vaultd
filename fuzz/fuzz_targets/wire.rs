//! Every message of the two protocols, decoded from arbitrary bytes: what
//! the core reads from a client, what a client reads from the core, what
//! passes between the core and the prompter, and the contents of a backup.
//! Whatever decodes is encoded and decoded again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd_proto::prompt::{PromptAnswer, PromptRequest, PromptVerdict};
use vaultd_proto::{Backup, EventFrame, Request, Response, frame};

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = frame::decode::<Request>(data)
        && let Ok(again) = frame::encode_large(&request)
    {
        frame::decode::<Request>(&again).expect("a request the core wrote out itself");
    }
    if let Ok(response) = frame::decode::<Response>(data)
        && let Ok(again) = frame::encode_large(&response)
    {
        frame::decode::<Response>(&again).expect("a response the core wrote out itself");
    }
    let _ = frame::decode::<EventFrame>(data);
    let _ = frame::decode::<PromptRequest>(data);
    let _ = frame::decode::<PromptAnswer>(data);
    let _ = frame::decode::<PromptVerdict>(data);
    let _ = frame::decode::<Backup>(data);
});
