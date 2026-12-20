use airp::{commands, help, VERSION};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(&args);
    std::process::exit(code);
}

fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        print!("{}", help::HELP);
        return 0;
    }
    match args[0].as_str() {
        "help" | "--help" | "-h" => {
            if args[0] == "help" && args.len() > 1 {
                match help::command_help(&args[1]) {
                    Some(text) => {
                        print!("{}", text);
                        0
                    }
                    None => {
                        eprintln!("airp: no help for {:?}; try `airp help`", args[1]);
                        1
                    }
                }
            } else {
                print!("{}", help::HELP);
                0
            }
        }
        "--version" | "-V" => {
            println!("airp {}", VERSION);
            0
        }
        command => {
            let rest = &args[1..];
            let result = match command {
                "init" => commands::init(rest),
                "create" => commands::create(rest),
                "make" => commands::make(rest),
                "sign" => commands::sign(rest),
                "info" => commands::info(rest),
                "verify" => commands::verify(rest),
                "push" => commands::push(rest),
                "update" => commands::update(rest),
                "doctor" => commands::doctor(rest),
                "redo" => commands::redo(rest),
                _ => {
                    eprintln!("airp: unknown command: {}", command);
                    eprint!("{}", help::HELP);
                    return 2;
                }
            };
            match result {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("airp: {}", e);
                    1
                }
            }
        }
    }
}
