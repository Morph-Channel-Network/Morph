#![no_std]
#![no_main]
#![forbid(unsafe_code)]
use ckb_std::{default_alloc, entry};
entry!(entrypoint);
default_alloc!();
use ckb_std::{
    ckb_constants::Source,
    high_level::{load_cell_type_hash, load_input_out_point, load_script},
};
fn entrypoint() -> i8 {
    let Ok(script) = load_script() else { return -1 };
    let args = script.args().raw_data();
    if args.len() != 32 {
        return -2;
    }
    let Ok(group_point) = load_input_out_point(0, Source::GroupInput) else {
        return -3;
    };
    let Ok(first_point) = load_input_out_point(1, Source::Input) else {
        return -4;
    };
    if group_point != first_point || load_input_out_point(1, Source::GroupInput).is_ok() {
        return -5;
    }
    let Ok(Some(state_hash)) = load_cell_type_hash(0, Source::Input) else {
        return -6;
    };
    if state_hash.as_slice() != args.as_ref() {
        return -7;
    }
    0
}
