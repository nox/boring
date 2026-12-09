use std::env;
use std::process;

fn main() {
    let mut args = env::args_os();
    let program = args.next().unwrap();
    let Some(output) = args.next() else {
        eprintln!("usage: {} <output>", program.to_string_lossy());
        process::exit(2);
    };
    if args.next().is_some() {
        eprintln!("usage: {} <output>", program.to_string_lossy());
        process::exit(2);
    }

    windows_bindgen::builder()
        .sys()
        .extern_fns()
        .filter("GetEnvironmentVariableA")
        .output(output)
        .write();
}
