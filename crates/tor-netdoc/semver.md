ADDED: `ParseInput` can take `Cow`s and can therefore be `'static`
BREAKING: `ParseInput::new` now takes `Into<Cow<str>>` (can break some call sites)
BREAKING: `ParseInput::file` and `line` now borrow from `self` too
ADDED: `IfThorough`, `ParseOptions.if_thorough`
ADDED: `ParseInput::maximally_faithful`, `ParseOptions::set_maximally_faithful`
BREAKING: `RouterDesc::family()` removed, `RouterDesc.family` is now `IfThorough`
BREAKING: `RouterDesc.family` no longer parsed by default
ADDED: Bad `family` items in routerdescs accepted by default
