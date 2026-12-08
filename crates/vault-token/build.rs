fn main() {
    // libfido2 ships a pkg-config file, but its library is all that is
    // needed and it has the same name everywhere.
    println!("cargo:rustc-link-lib=fido2");
}
