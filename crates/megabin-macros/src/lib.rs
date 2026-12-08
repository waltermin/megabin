use proc_macro::{Delimiter, Ident, Literal, Spacing, Span, TokenStream, TokenTree};

fn compile_error(msg: &str) -> TokenStream {
    format!("compile_error!({msg:?});").parse().unwrap()
}

/// Split `tokens` at top-level occurrences of the punctuation `sep`, treating
/// `<...>` as nesting (but not the `>` of `->`). Drops a trailing empty chunk.
fn split_top_level(tokens: Vec<TokenTree>, sep: char) -> Vec<Vec<TokenTree>> {
    let mut out: Vec<Vec<TokenTree>> = vec![Vec::new()];
    let mut depth = 0i32;
    let mut after_joint_dash = false;
    for tt in tokens {
        let mut joint_dash = false;
        if let TokenTree::Punct(p) = &tt {
            match p.as_char() {
                c if c == sep && depth == 0 => {
                    out.push(Vec::new());
                    after_joint_dash = false;
                    continue;
                }
                '<' => depth += 1,
                '>' if !after_joint_dash => depth -= 1,
                '-' => joint_dash = p.spacing() == Spacing::Joint,
                _ => {}
            }
        }
        after_joint_dash = joint_dash;
        out.last_mut().unwrap().push(tt);
    }
    if out.last().is_some_and(|c| c.is_empty()) {
        out.pop();
    }
    out
}

/// Split at the first top-level single `:` (not part of a `::` path separator).
fn split_at_colon(tokens: Vec<TokenTree>) -> Option<(Vec<TokenTree>, Vec<TokenTree>)> {
    let mut depth = 0i32;
    let mut after_joint_colon = false;
    for (i, tt) in tokens.iter().enumerate() {
        let mut joint_colon = false;
        if let TokenTree::Punct(p) = tt {
            match p.as_char() {
                ':' if depth == 0 && !after_joint_colon && p.spacing() == Spacing::Alone => {
                    return Some((tokens[..i].to_vec(), tokens[i + 1..].to_vec()));
                }
                ':' => joint_colon = p.spacing() == Spacing::Joint,
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
        }
        after_joint_colon = joint_colon;
    }
    None
}

fn is_punct(tt: Option<&TokenTree>, c: char) -> bool {
    matches!(tt, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

fn is_ident(tt: Option<&TokenTree>, name: &str) -> bool {
    matches!(tt, Some(TokenTree::Ident(id)) if id.to_string() == name)
}

/// Parsed attribute arguments: `name = "symbol"` and `crate = path::to::megabin`.
struct Args {
    name: Option<String>,
    /// Path to the `megabin` crate, for re-exports through wrapper crates.
    krate: TokenStream,
}

fn parse_args(attr: TokenStream, macro_name: &str, allow_name: bool) -> Result<Args, String> {
    let mut args = Args {
        name: None,
        krate: "::megabin".parse().unwrap(),
    };
    for arg in split_top_level(attr.into_iter().collect(), ',') {
        let key = match arg.first() {
            Some(TokenTree::Ident(id)) if is_punct(arg.get(1), '=') => id.to_string(),
            _ => return Err(format!("#[{macro_name}]: expected `key = value` arguments")),
        };
        let value = &arg[2..];
        match (key.as_str(), value) {
            ("name", [TokenTree::Literal(lit)]) if allow_name => {
                let raw = lit.to_string();
                let Some(name) = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
                    return Err("expected string literal for `name = \"...\"`".into());
                };
                if name.is_empty()
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    || name.starts_with(|c: char| c.is_ascii_digit())
                {
                    return Err(format!("invalid entrypoint symbol name: `{name}`"));
                }
                args.name = Some(name.to_string());
            }
            ("crate", path) if !path.is_empty() => args.krate = path.iter().cloned().collect(),
            _ => {
                let allowed = if allow_name { "`name = \"...\"`, `crate = path`" } else { "`crate = path`" };
                return Err(format!("#[{macro_name}]: unexpected argument `{key}` (allowed: {allowed})"));
            }
        }
    }
    Ok(args)
}

/// `const _: () = { <krate>::__private::assert_task_shareable::<T>(); ... };`
fn shareable_assertions(krate: &TokenStream, checks: &[(TokenStream, TokenStream)]) -> TokenStream {
    if checks.is_empty() {
        return TokenStream::new();
    }
    let body: String = checks
        .iter()
        .map(|(attrs, ty)| format!("{attrs} {krate}::__private::assert_task_shareable::<{ty}>();"))
        .collect();
    format!("const _: () = {{ {body} }};").parse().unwrap()
}

/// The type an entrypoint argument must check: `T` for `&T`/`&mut T` (writing
/// through it can only store shareable values), nothing for raw pointers
/// (dereferencing them is already `unsafe`), and the type itself otherwise.
fn entrypoint_arg_check(ty: Vec<TokenTree>) -> Option<TokenStream> {
    if is_punct(ty.first(), '*') {
        return None;
    }
    let mut rest = &ty[..];
    if is_punct(rest.first(), '&') {
        rest = &rest[1..];
        if is_punct(rest.first(), '\'') {
            rest = &rest[2..];
        }
        if is_ident(rest.first(), "mut") {
            rest = &rest[1..];
        }
    }
    Some(rest.iter().cloned().collect())
}

/// Marks a function as an independent multi-entrypoint call target.
///
/// The `megabin` pass will isolate all statics reachable from this
/// entrypoint into its top-level stack frame and export it as a C-ABI symbol
/// (using either the function's name or `name = "..."`).
///
/// Arguments and the return value must be `megabin::TaskShareable` (for
/// `&T`/`&mut T` arguments, `T`; raw pointers are exempt). When re-exported
/// through another crate, pass `crate = path::to::megabin`.
///
/// Usage:
/// ```ignore
/// #[megabin::entrypoint]
/// pub fn uart_task() -> ! { ... }
///
/// #[megabin::entrypoint(name = "custom_task")]
/// fn my_task(arg: u32) -> ! { ... }
/// ```
#[proc_macro_attribute]
pub fn entrypoint(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = match parse_args(attr, "entrypoint", true) {
        Ok(args) => args,
        Err(e) => return compile_error(&e),
    };

    let tokens: Vec<TokenTree> = item.into_iter().collect();

    // Locate the top-level `fn` keyword (skipping leading attributes/visibility/qualifiers).
    let mut fn_idx = None;
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                // Skip attribute `#` `[...]`
                i += 2;
                continue;
            }
            TokenTree::Ident(id) if id.to_string() == "fn" => {
                fn_idx = Some(i);
                break;
            }
            _ => i += 1,
        }
    }

    let Some(fn_idx) = fn_idx else {
        return compile_error("#[entrypoint] can only be applied to a function");
    };

    let Some(TokenTree::Ident(fn_ident)) = tokens.get(fn_idx + 1) else {
        return compile_error("#[entrypoint] expected a function name after `fn`");
    };
    let fn_name = fn_ident.to_string();

    // Reject generic functions as entrypoints.
    if let Some(TokenTree::Punct(p)) = tokens.get(fn_idx + 2) {
        if p.as_char() == '<' {
            return compile_error("#[entrypoint] functions cannot be generic");
        }
    }

    // Ensure the function has a parameter list.
    if !matches!(
        tokens.get(fn_idx + 2),
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
    ) {
        return compile_error("#[entrypoint] expected function parameter list");
    }

    // Check if an `extern` ABI was already specified before `fn`.
    let has_extern = (0..fn_idx).any(|idx| {
        matches!(&tokens[idx], TokenTree::Ident(id) if id.to_string() == "extern")
    });

    // Arguments and return values cross between the caller and the entrypoint's
    // statics frame (which dies on return or restart), so they must be
    // `TaskShareable`. `-> !` and `()` returns need no check.
    let mut checks: Vec<(TokenStream, TokenStream)> = Vec::new();
    if let Some(TokenTree::Group(params)) = tokens.get(fn_idx + 2) {
        for param in split_top_level(params.stream().into_iter().collect(), ',') {
            if let Some((_, ty)) = split_at_colon(param) {
                if let Some(check) = entrypoint_arg_check(ty) {
                    checks.push((TokenStream::new(), check));
                }
            }
        }
    }
    if is_punct(tokens.get(fn_idx + 3), '-') && is_punct(tokens.get(fn_idx + 4), '>') {
        let ret: Vec<TokenTree> = tokens[fn_idx + 5..]
            .iter()
            .take_while(|tt| {
                !matches!(tt, TokenTree::Group(g) if g.delimiter() == Delimiter::Brace)
                    && !is_ident(Some(tt), "where")
            })
            .cloned()
            .collect();
        let is_never = ret.len() == 1 && is_punct(ret.first(), '!');
        let is_unit = matches!(&ret[..], [TokenTree::Group(g)] if g.delimiter() == Delimiter::Parenthesis && g.stream().is_empty());
        if !is_never && !is_unit {
            checks.push((TokenStream::new(), ret.into_iter().collect()));
        }
    }

    let export_name = args.name.unwrap_or_else(|| fn_name.clone());
    let internal_export = format!("__megabin_ep__{export_name}");
    let meta_static_name = format!("__MEGABIN_EP_META_{export_name}");

    let mut out = TokenStream::new();

    // Emit `#[inline(never)]` and `#[unsafe(export_name = "__megabin_ep__<export_name>")]`
    // so the LLVM pass can identify the exported name and synthesize the wrapper cleanly.
    let attrs: TokenStream = format!(
        "#[inline(never)] #[unsafe(export_name = {internal_export:?})]"
    )
    .parse()
    .unwrap();
    out.extend(attrs);

    // Emit the function tokens, inserting `extern "C"` right before `fn` if not already present.
    for (idx, tt) in tokens.into_iter().enumerate() {
        if idx == fn_idx && !has_extern {
            out.extend([
                TokenTree::Ident(Ident::new("extern", Span::call_site())),
                TokenTree::Literal(Literal::string("C")),
            ]);
        }
        out.extend([tt]);
    }

    // Emit a `#[used]` pointer into `.megabin.entrypoints` so LTO roots the entrypoint
    // and the LLVM pass discovers it automatically (compatible with C metadata too).
    // Self-contained inside `const _: ()` so re-exporting `#[entrypoint]` through
    // wrapper crates (like `hubris-monolith`) requires zero direct deps on `megabin`.
    let meta: TokenStream = format!(
        r#"
        const _: () = {{
            #[repr(transparent)]
            struct __MegabinEntryPtr(*const ());
            unsafe impl ::core::marker::Sync for __MegabinEntryPtr {{}}
            #[used]
            #[unsafe(link_section = ".megabin.entrypoints")]
            static {meta_static_name}: __MegabinEntryPtr =
                __MegabinEntryPtr({fn_name} as *const ());
        }};
        "#
    )
    .parse()
    .unwrap();
    out.extend(meta);
    out.extend(shareable_assertions(&args.krate, &checks));
    out
}

/// Marks a `static` as intentionally shared across all entrypoints (or backed by
/// fixed memory such as MMIO/DMA buffers). The `megabin` pass leaves it
/// untouched in its own section rather than isolating it per-entrypoint.
///
/// The static's type must implement `megabin::TaskShareable`. When re-exported
/// through another crate, pass `crate = path::to::megabin`.
#[proc_macro_attribute]
pub fn shared_static(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = match parse_args(attr, "shared_static", false) {
        Ok(args) => args,
        Err(e) => return compile_error(&e),
    };
    let tokens: Vec<TokenTree> = item.clone().into_iter().collect();
    let Some(static_idx) = tokens.iter().position(|tt| is_ident(Some(tt), "static")) else {
        return compile_error("#[shared_static] can only be applied to a `static`");
    };
    let mut rest = tokens[static_idx + 1..].to_vec();
    if is_ident(rest.first(), "mut") {
        rest.remove(0);
    }
    let Some((_, after_colon)) = split_at_colon(rest) else {
        return compile_error("#[shared_static] expected `static NAME: Type = ...;`");
    };
    let ty: TokenStream = split_top_level(after_colon, '=')
        .into_iter()
        .next()
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut out: TokenStream = "#[unsafe(link_section = \".megabin.shared\")]"
        .parse()
        .unwrap();
    out.extend(item);
    out.extend(shareable_assertions(&args.krate, &[(TokenStream::new(), ty)]));
    out
}

/// Derives `megabin::TaskShareable` for a non-generic struct whose fields are
/// all `TaskShareable` (checked at compile time, honoring `#[cfg]` on fields).
/// When re-exported through another crate, add
/// `#[task_shareable(crate = path::to::megabin)]`.
#[proc_macro_derive(TaskShareable, attributes(task_shareable))]
pub fn derive_task_shareable(item: TokenStream) -> TokenStream {
    let tokens: Vec<TokenTree> = item.into_iter().collect();
    let mut krate: TokenStream = "::megabin".parse().unwrap();
    let mut i = 0;
    while is_punct(tokens.get(i), '#') {
        if let Some(TokenTree::Group(g)) = tokens.get(i + 1) {
            let inner: Vec<TokenTree> = g.stream().into_iter().collect();
            if is_ident(inner.first(), "task_shareable") {
                let Some(TokenTree::Group(args)) = inner.get(1) else {
                    return compile_error("expected `#[task_shareable(crate = path)]`");
                };
                match parse_args(args.stream(), "task_shareable", false) {
                    Ok(args) => krate = args.krate,
                    Err(e) => return compile_error(&e),
                }
            }
        }
        i += 2;
    }
    let Some(kw) = tokens[i..].iter().position(|tt| {
        matches!(tt, TokenTree::Ident(id) if ["struct", "enum", "union"].contains(&id.to_string().as_str()))
    }) else {
        return compile_error("#[derive(TaskShareable)] expected a struct");
    };
    let kw = i + kw;
    if !is_ident(tokens.get(kw), "struct") {
        return compile_error(
            "#[derive(TaskShareable)] only supports structs; use `unsafe impl TaskShareable` for enums and unions",
        );
    }
    let Some(TokenTree::Ident(name)) = tokens.get(kw + 1) else {
        return compile_error("#[derive(TaskShareable)] expected a struct name");
    };
    if is_punct(tokens.get(kw + 2), '<') {
        return compile_error(
            "#[derive(TaskShareable)] does not support generic structs; use `unsafe impl TaskShareable`",
        );
    }

    let mut checks: Vec<(TokenStream, TokenStream)> = Vec::new();
    if let Some(TokenTree::Group(body)) = tokens.get(kw + 2) {
        let named = body.delimiter() == Delimiter::Brace;
        for field in split_top_level(body.stream().into_iter().collect(), ',') {
            // Keep `#[cfg(...)]` so assertions follow the same configuration.
            let mut cfgs = TokenStream::new();
            let mut j = 0;
            while is_punct(field.get(j), '#') {
                if let Some(TokenTree::Group(attr)) = field.get(j + 1) {
                    if is_ident(attr.stream().into_iter().next().as_ref(), "cfg") {
                        cfgs.extend(field[j..j + 2].iter().cloned());
                    }
                }
                j += 2;
            }
            let mut field = field[j..].to_vec();
            if is_ident(field.first(), "pub") {
                field.remove(0);
                if matches!(field.first(), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis) {
                    field.remove(0);
                }
            }
            let ty = if named {
                match split_at_colon(field) {
                    Some((_, ty)) => ty,
                    None => return compile_error("#[derive(TaskShareable)] could not parse a field"),
                }
            } else {
                field
            };
            checks.push((cfgs, ty.into_iter().collect()));
        }
    }

    let mut out: TokenStream = format!("unsafe impl {krate}::TaskShareable for {name} {{}}")
        .parse()
        .unwrap();
    out.extend(shareable_assertions(&krate, &checks));
    out
}

/// Marks a `static` as pinned per-task TLS placed at the start of the task's
/// `r9`-relative static block (after any `--reserve-prefix` bytes).
#[proc_macro_attribute]
pub fn task_tls(attr: TokenStream, item: TokenStream) -> TokenStream {
    if !attr.is_empty() {
        return compile_error("#[task_tls] does not take any arguments");
    }
    let mut out: TokenStream = "#[unsafe(link_section = \".megabin.tls\")]"
        .parse()
        .unwrap();
    out.extend(item);
    out
}
