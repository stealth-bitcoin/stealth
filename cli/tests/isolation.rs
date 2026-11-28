//! What a process started through `common::isolated` sees; api/tests/isolation.rs checks that
//! every test starts its processes that way.

mod common;

// cargo starts this test with its own CARGO_* variables, among others: the child sees none
// of them, only HOME and PATH, and starts in the temp working directory.
#[test]
fn a_child_of_the_helper_sees_only_temp_dirs_and_path() {
    let mut env = common::isolated("env");
    let output = env.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut seen: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    seen.sort();
    let mut expected = vec![format!("HOME={}", env.path("home").display())];
    expected.extend(std::env::var_os("PATH").map(|path| format!("PATH={}", path.display())));
    assert_eq!(seen, expected);

    let mut pwd = common::isolated("pwd");
    let output = pwd.arg("-P").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let cwd = std::fs::canonicalize(pwd.path("cwd")).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        cwd.display().to_string()
    );
}
