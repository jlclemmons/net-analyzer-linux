// Compiles the bundled app icons (the speed-test arrows) into a GResource so
// they resolve by name regardless of the system icon theme — the stock
// cross-theme icon set has only chevrons, no full arrows.
fn main() {
    glib_build_tools::compile_resources(
        &["../../data/icons"],
        "resources/icons.gresource.xml",
        "icons.gresource",
    );
}
