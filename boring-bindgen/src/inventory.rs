use crate::{check_requested, workspace_root, write_or_check};
use anyhow::{anyhow, bail, Context, Result};
use quote::ToTokens;
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use syn::{Expr, Fields, ForeignItem, Item, Type, Visibility};

const FEATURES: &[&str] = &[
    "credential",
    "fips",
    "mldsa",
    "mlkem",
    "prf",
    "rpk",
    "slhdsa",
    "underscore-wildcards",
];

#[derive(Debug, Deserialize)]
struct InventoryConfig {
    expected_api_version: u32,
    headers: Vec<String>,
    #[serde(default)]
    anon_enums: BTreeMap<String, String>,
    #[serde(default)]
    platform_types: BTreeMap<String, PlatformType>,
    #[serde(default)]
    ignore: BTreeSet<String>,
    #[serde(default)]
    handwritten: BTreeSet<String>,
    #[serde(default)]
    extra: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PlatformType {
    PointerWidthUint,
    Struct,
    Typedef,
    Union,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
struct Scope {
    test: bool,
    feature: Option<String>,
}

type EnumGroups = BTreeMap<Scope, BTreeMap<String, BTreeMap<String, Expr>>>;

#[derive(Clone, Debug)]
struct Reference {
    scope: Scope,
    member: Option<String>,
}

enum TypeCategory {
    Struct,
    Opaque,
    Alias,
}

#[derive(Default)]
struct Bindings {
    functions: BTreeMap<String, syn::Signature>,
    structs: BTreeMap<String, syn::ItemStruct>,
    unions: BTreeMap<String, syn::ItemUnion>,
    aliases: BTreeMap<String, Type>,
    constants: BTreeMap<String, (Type, Expr)>,
    associated_constants: BTreeMap<String, BTreeMap<String, Expr>>,
    c_typedef_enums: BTreeSet<String>,
}

impl Bindings {
    fn merge(&mut self, other: Self) {
        self.functions.extend(other.functions);
        self.structs.extend(other.structs);
        self.unions.extend(other.unions);
        self.aliases.extend(other.aliases);
        self.constants.extend(other.constants);
        for (owner, constants) in other.associated_constants {
            self.associated_constants
                .entry(owner)
                .or_default()
                .extend(constants);
        }
        self.c_typedef_enums.extend(other.c_typedef_enums);
    }
}

pub fn run() -> Result<()> {
    let root = workspace_root();
    let check = check_requested();
    let config_path = root.join("boring-sys/ffi-inventory-config.yaml");
    let inventory_config: InventoryConfig = serde_yaml::from_str(
        &fs::read_to_string(&config_path)
            .with_context(|| format!("could not read {}", config_path.display()))?,
    )?;
    let generated_config = generated_config_source(&inventory_config);
    write_or_check(
        &root.join("boring-sys/generated/ffi_inventory_config.rs"),
        &generated_config,
        check,
    )?;
    let platform_types = generated_platform_types_source(&inventory_config);
    write_or_check(
        &root.join("boring-sys/generated/ffi_platform_types.rs"),
        &platform_types,
        check,
    )?;

    lint_ffi_paths(&root.join("boring/src"))?;
    let mut references = discover_references(&root.join("boring/src"), &inventory_config)?;
    references
        .entry("CRYPTO_library_init".to_owned())
        .or_default()
        .push(Reference {
            scope: Scope::default(),
            member: None,
        });
    for extra in &inventory_config.extra {
        references
            .entry(extra.clone())
            .or_default()
            .push(Reference {
                scope: Scope::default(),
                member: None,
            });
    }

    let bindings_paths = find_bindings(&root)?;
    let mut bindings = Bindings::default();
    for path in &bindings_paths {
        bindings.merge(parse_bindings(path)?);
    }
    let generated = generate_file(&references, &bindings, &inventory_config)?;
    write_or_check(
        &root.join("boring-sys/generated/ffi_items.rs"),
        &generated,
        check,
    )?;

    let include = find_include_path(
        bindings_paths
            .first()
            .ok_or_else(|| anyhow!("no generated bindings were found"))?,
    )?;
    let metadata = metadata_yaml(&inventory_config, &include, &bindings)?;
    write_or_check(
        &root.join("boring-sys/ffi-inventory.yaml"),
        &metadata,
        check,
    )
}

fn generated_config_source(config: &InventoryConfig) -> String {
    let entries = config
        .anon_enums
        .iter()
        .map(|(sentinel, name)| format!("(\"{sentinel}\", \"{name}\")"))
        .collect::<Vec<_>>()
        .join(", ");
    let platform_type_overrides = config
        .platform_types
        .iter()
        .filter(|(_, kind)| **kind == PlatformType::PointerWidthUint)
        .map(|(name, _)| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "// @generated by boring-bindgen. Do not edit.\n\n\
         pub(crate) const EXPECTED_API_VERSION: &str = \"{}\";\n\
         pub(crate) const ANON_ENUMS: &[(&str, &str)] = &[{entries}];\n\
         pub(crate) const PLATFORM_TYPE_OVERRIDES: &[&str] = &[{platform_type_overrides}];\n",
        config.expected_api_version
    )
}

fn generated_platform_types_source(config: &InventoryConfig) -> String {
    let mut lines = vec![
        "// @generated by boring-bindgen. Do not edit.".to_owned(),
        String::new(),
    ];
    for (name, kind) in &config.platform_types {
        if *kind != PlatformType::PointerWidthUint {
            continue;
        }
        lines.extend([
            "#[cfg(target_pointer_width = \"64\")]".to_owned(),
            format!("pub type {name} = u64;"),
            "#[cfg(target_pointer_width = \"32\")]".to_owned(),
            format!("pub type {name} = u32;"),
            String::new(),
        ]);
    }
    lines.join("\n")
}

fn lint_ffi_paths(source_dir: &Path) -> Result<()> {
    let mut violations = Vec::new();
    for path in rust_sources(source_dir)? {
        let source = fs::read_to_string(&path)?;
        let code = mask(&source, true);
        for (index, line) in code.lines().enumerate() {
            if line.trim_start().starts_with("use ffi::")
                || line.contains("crate::ffi::")
                || line.contains("boring_sys::")
            {
                violations.push(format!("{}:{}", path.display(), index + 1));
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "FFI items must use the `ffi::` path: {}",
            violations.join(", ")
        );
    }
    Ok(())
}

fn discover_references(
    source_dir: &Path,
    config: &InventoryConfig,
) -> Result<BTreeMap<String, Vec<Reference>>> {
    let sources = rust_sources(source_dir)?
        .into_iter()
        .map(|path| {
            let relative = path
                .strip_prefix(source_dir)
                .expect("source is below source root")
                .to_string_lossy()
                .replace('\\', "/");
            Ok((relative, fs::read_to_string(path)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut production: BTreeMap<(String, Option<String>), BTreeSet<BTreeSet<String>>> =
        BTreeMap::new();
    let mut tests: BTreeMap<(String, Option<String>), BTreeSet<BTreeSet<String>>> = BTreeMap::new();

    for bits in 0..(1usize << FEATURES.len()) {
        let selected = FEATURES
            .iter()
            .enumerate()
            .filter(|(index, _)| bits & (1 << index) != 0)
            .map(|(_, feature)| (*feature).to_owned())
            .collect::<BTreeSet<_>>();
        if selected.contains("rpk") && selected.contains("credential") {
            continue;
        }
        for testing in [false, true] {
            for (name, member) in references_for(&sources, &selected, testing)? {
                if config.ignore.contains(&name) || config.handwritten.contains(&name) {
                    continue;
                }
                let destination = if testing { &mut tests } else { &mut production };
                destination
                    .entry((name, member))
                    .or_default()
                    .insert(selected.clone());
            }
        }
    }

    let mut result: BTreeMap<String, Vec<Reference>> = BTreeMap::new();
    let keys = production
        .keys()
        .chain(tests.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    for key in keys {
        let (name, member) = &key;
        let (sets, test) = if let Some(sets) = production.get(&key) {
            (minimal_sets(sets), false)
        } else {
            (
                minimal_sets(tests.get(&key).expect("key came from tests")),
                true,
            )
        };
        let has_credential = sets
            .iter()
            .any(|set| set.len() == 1 && set.contains("credential"));
        for set in sets {
            if has_credential && set.len() == 1 && set.contains("rpk") {
                continue;
            }
            let mut features = set.into_iter().collect::<Vec<_>>();
            if features.contains(&"credential".to_owned()) {
                features.retain(|feature| feature != "rpk");
            }
            if features.len() > 1 {
                bail!("{name} requires multiple features: {features:?}");
            }
            result.entry(name.clone()).or_default().push(Reference {
                scope: Scope {
                    test,
                    feature: features.pop(),
                },
                member: member.clone(),
            });
        }
    }
    Ok(result)
}

fn references_for(
    sources: &[(String, String)],
    selected: &BTreeSet<String>,
    testing: bool,
) -> Result<BTreeSet<(String, Option<String>)>> {
    let mut effective = selected.clone();
    if effective.contains("rpk") {
        effective.insert("credential".to_owned());
    }
    let pattern = Regex::new(r"(?x)(?:^|[^\w:])ffi::((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)")
        .expect("valid reference regex");
    let mut result = BTreeSet::new();
    for (relative, source) in sources {
        if !testing
            && (format!("/{relative}").contains("/test/") || relative.starts_with("x509/tests/"))
        {
            continue;
        }
        let file_feature = match relative.as_str() {
            "mldsa.rs" => Some("mldsa"),
            "mlkem.rs" => Some("mlkem"),
            "prf.rs" => Some("prf"),
            "slhdsa.rs" => Some("slhdsa"),
            "ssl/credential.rs" => Some("credential"),
            _ => None,
        };
        if file_feature.is_some_and(|feature| !effective.contains(feature)) {
            continue;
        }
        let code = apply_cfg(source, &effective, testing)?;
        for captures in pattern.captures_iter(&code) {
            let mut parts = captures[1].split("::");
            let Some(first) = parts.next() else { continue };
            let mut second = parts.next().map(str::to_owned);
            if first == "internal" {
                if let Some(name) = second.take() {
                    result.insert((name, None));
                }
                continue;
            }
            if second.as_deref().is_some_and(|name| {
                matches!(name, "as_ptr" | "default" | "from" | "try_from" | "MAX")
            }) {
                second = None;
            }
            result.insert((first.to_owned(), second));
        }
    }
    Ok(result)
}

fn minimal_sets(sets: &BTreeSet<BTreeSet<String>>) -> Vec<BTreeSet<String>> {
    let mut ordered = sets.iter().cloned().collect::<Vec<_>>();
    ordered.sort_by_key(|set| (set.len(), set.iter().cloned().collect::<Vec<_>>()));
    let mut result: Vec<BTreeSet<String>> = Vec::new();
    for set in ordered {
        if !result.iter().any(|previous| previous.is_subset(&set)) {
            result.push(set);
        }
    }
    result
}

fn parse_bindings(path: &Path) -> Result<Bindings> {
    let source = fs::read_to_string(path)
        .with_context(|| format!("could not read bindings at {}", path.display()))?;
    let file = syn::parse_file(&source).context("could not parse generated bindings")?;
    let mut result = Bindings::default();
    for item in file.items {
        match item {
            Item::ForeignMod(item) => {
                for foreign in item.items {
                    if let ForeignItem::Fn(function) = foreign {
                        result
                            .functions
                            .insert(function.sig.ident.to_string(), function.sig);
                    }
                }
            }
            Item::Struct(item) => {
                result.structs.insert(item.ident.to_string(), item);
            }
            Item::Union(item) => {
                result.unions.insert(item.ident.to_string(), item);
            }
            Item::Type(item) => {
                result.aliases.insert(item.ident.to_string(), *item.ty);
            }
            Item::Const(item) => {
                if let Some(name) = item
                    .ident
                    .to_string()
                    .strip_prefix("__BORING_SYS_C_TYPEDEF_ENUM_")
                {
                    result.c_typedef_enums.insert(name.to_owned());
                    continue;
                }
                result
                    .constants
                    .insert(item.ident.to_string(), (*item.ty, *item.expr));
            }
            Item::Impl(item) => {
                let Type::Path(owner) = *item.self_ty else {
                    continue;
                };
                let Some(owner) = owner.path.get_ident() else {
                    continue;
                };
                for child in item.items {
                    if let syn::ImplItem::Const(constant) = child {
                        result
                            .associated_constants
                            .entry(owner.to_string())
                            .or_default()
                            .insert(constant.ident.to_string(), constant.expr);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(result)
}

fn generate_file(
    references: &BTreeMap<String, Vec<Reference>>,
    bindings: &Bindings,
    config: &InventoryConfig,
) -> Result<String> {
    let mut functions: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut structs: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut opaques: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut aliases: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut enums: EnumGroups = BTreeMap::new();
    let mut constants: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut unresolved = Vec::new();

    for (name, refs) in references {
        let scopes = refs
            .iter()
            .map(|reference| reference.scope.clone())
            .collect::<BTreeSet<_>>();
        if let Some(signature) = bindings.functions.get(name) {
            let declaration = function_declaration(signature)?;
            for scope in scopes {
                functions
                    .entry(scope)
                    .or_default()
                    .push(declaration.clone());
            }
            continue;
        }

        let members = refs
            .iter()
            .filter_map(|reference| reference.member.clone())
            .collect::<BTreeSet<_>>();
        if name == "ErrLib" {
            for scope in scopes {
                enums
                    .entry(scope)
                    .or_default()
                    .entry(name.clone())
                    .or_default();
            }
            continue;
        }
        if let Some(available) = bindings.associated_constants.get(name) {
            let selected = if members.is_empty() {
                available.clone()
            } else {
                members
                    .iter()
                    .map(|member| {
                        available
                            .get(member)
                            .cloned()
                            .map(|expression| (member.clone(), expression))
                            .ok_or_else(|| {
                                anyhow!("missing {name}::{member} in generated bindings")
                            })
                    })
                    .collect::<Result<BTreeMap<_, _>>>()?
            };
            for scope in scopes {
                enums
                    .entry(scope)
                    .or_default()
                    .entry(name.clone())
                    .or_default()
                    .extend(selected.clone());
            }
            continue;
        }

        if bindings.structs.contains_key(name)
            || bindings.aliases.contains_key(name)
            || matches!(name.as_str(), "BN_ULONG" | "ErrLib")
        {
            if let Some(platform_type) = config.platform_types.get(name) {
                if *platform_type == PlatformType::PointerWidthUint {
                    for scope in &scopes {
                        for (width, ty) in [("64", "u64"), ("32", "u32")] {
                            aliases.entry(Scope::default()).or_default().push(
                                conditional_declaration(
                                    scope,
                                    &format!("target_pointer_width = \"{width}\""),
                                    &format!("type {name} = {ty};"),
                                ),
                            );
                        }
                    }
                }
                continue;
            }
            let declarations = if let Some(declarations) = record_declarations(name, bindings)? {
                declarations
            } else {
                vec![type_declaration(name, bindings)?]
            };
            for scope in scopes {
                for (category, declaration) in &declarations {
                    match category {
                        TypeCategory::Struct => structs.entry(scope.clone()).or_default(),
                        TypeCategory::Opaque => opaques.entry(scope.clone()).or_default(),
                        TypeCategory::Alias => aliases.entry(scope.clone()).or_default(),
                    }
                    .push(declaration.clone());
                }
            }
            continue;
        }

        if let Some((ty, expression)) = bindings.constants.get(name) {
            let declaration = constant_declaration(name, ty, expression)?;
            for scope in scopes {
                constants
                    .entry(scope)
                    .or_default()
                    .push(declaration.clone());
            }
            continue;
        }
        unresolved.push(name.clone());
    }
    if !unresolved.is_empty() {
        bail!("unresolved FFI references: {}", unresolved.join(", "));
    }

    let (enums, typedef_enums) = partition_enums(enums, &bindings.c_typedef_enums);
    Ok(format!(
        "// @generated by boring-bindgen. Do not edit.\n\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        item_section("functions", render_declarations(functions)),
        item_section("structs", render_declarations(structs)),
        item_section("opaques", render_declarations(opaques)),
        item_section("aliases", render_declarations(aliases)),
        item_section("enums", render_enums(enums)?),
        item_section("typedef_enums", render_enums(typedef_enums)?),
        item_section("constants", render_declarations(constants)),
    ))
}

fn partition_enums(
    groups: EnumGroups,
    c_typedef_enums: &BTreeSet<String>,
) -> (EnumGroups, EnumGroups) {
    let mut enums: EnumGroups = BTreeMap::new();
    let mut typedef_enums: EnumGroups = BTreeMap::new();
    for (scope, values) in groups {
        for (name, variants) in values {
            let destination = if c_typedef_enums.contains(&name) {
                &mut typedef_enums
            } else {
                &mut enums
            };
            destination
                .entry(scope.clone())
                .or_default()
                .insert(name, variants);
        }
    }
    (enums, typedef_enums)
}

fn record_declarations(
    name: &str,
    bindings: &Bindings,
) -> Result<Option<Vec<(TypeCategory, String)>>> {
    if name == "_STACK" {
        return Ok(None);
    }
    let mut current = name.to_owned();
    let mut seen = BTreeSet::new();
    let mut declarations = Vec::new();
    while let Some(ty) = bindings.aliases.get(&current) {
        let Type::Path(path) = ty else {
            return Ok(None);
        };
        let Some(target) = path.path.get_ident() else {
            return Ok(None);
        };
        if !seen.insert(current.clone()) {
            bail!("type alias cycle involving {current}");
        }
        let mut ty = ty.clone();
        normalize_type(&mut ty);
        declarations.push((
            TypeCategory::Alias,
            format!("type {current} = {};", compact_tokens(&ty)),
        ));
        current = target.to_string();
    }
    let Some(record) = bindings.structs.get(&current) else {
        return Ok(None);
    };
    declarations.push(struct_declaration(&current, record)?);
    Ok(Some(declarations))
}

fn struct_declaration(name: &str, record: &syn::ItemStruct) -> Result<(TypeCategory, String)> {
    let public = match &record.fields {
        Fields::Named(fields) => fields
            .named
            .iter()
            .filter(|field| matches!(field.vis, Visibility::Public(_)))
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    if public.is_empty() {
        return Ok((TypeCategory::Opaque, format!("struct {name};")));
    }
    let fields = public
        .into_iter()
        .map(|field| {
            let ident = field.ident.as_ref().expect("named field");
            let mut ty = field.ty.clone();
            normalize_type(&mut ty);
            format!("    {ident}: {},", compact_tokens(&ty))
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok((
        TypeCategory::Struct,
        format!("struct {name} {{\n{fields}\n}}"),
    ))
}

fn function_declaration(signature: &syn::Signature) -> Result<String> {
    let mut arguments = Vec::new();
    for argument in &signature.inputs {
        match argument {
            syn::FnArg::Typed(argument) => {
                let mut ty = (*argument.ty).clone();
                normalize_type(&mut ty);
                arguments.push(compact_tokens(&ty));
            }
            syn::FnArg::Receiver(_) => bail!("unexpected receiver in FFI function"),
        }
    }
    let output = if let syn::ReturnType::Type(_, ty) = &signature.output {
        let mut ty = (**ty).clone();
        normalize_type(&mut ty);
        format!(" -> {}", compact_tokens(&ty))
    } else {
        String::new()
    };
    let arguments = if signature.variadic.is_some() {
        if arguments.is_empty() {
            "...".to_owned()
        } else {
            format!("{}, ...", arguments.join(", "))
        }
    } else {
        arguments.join(", ")
    };
    Ok(format!("fn {}({}){output};", signature.ident, arguments))
}

fn type_declaration(name: &str, bindings: &Bindings) -> Result<(TypeCategory, String)> {
    if name == "_STACK" {
        return Ok((
            TypeCategory::Alias,
            "type _STACK = OPENSSL_STACK;".to_owned(),
        ));
    }
    let mut ty = bindings
        .aliases
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow!("missing type {name} in generated bindings"))?;
    normalize_type(&mut ty);
    Ok((
        TypeCategory::Alias,
        format!("type {name} = {};", compact_tokens(&ty)),
    ))
}

fn constant_declaration(name: &str, ty: &Type, expression: &Expr) -> Result<String> {
    let mut ty = ty.clone();
    let mut expression = expression.clone();
    normalize_type(&mut ty);
    rename_err_lib_expr(&mut expression);
    Ok(format!(
        "const {name}: {} = {};",
        compact_tokens(&ty).replace("_bindgen_ty_1", "ErrLib"),
        compact_tokens(&expression).replace("_bindgen_ty_1", "ErrLib")
    ))
}

fn render_declarations(groups: BTreeMap<Scope, Vec<String>>) -> String {
    let mut lines = Vec::new();
    for (scope, declarations) in groups {
        let mut seen = BTreeSet::new();
        for declaration in declarations {
            if !seen.insert(declaration.clone()) {
                continue;
            }
            lines.extend(scope_attributes(&scope));
            lines.push(format!("    {}", declaration.replace('\n', "\n    ")));
        }
    }
    lines.join("\n")
}

fn render_enums(groups: EnumGroups) -> Result<String> {
    let mut lines = Vec::new();
    for (scope, values) in groups {
        for (name, variants) in values {
            lines.extend(scope_attributes(&scope));
            lines.push(format!("    enum {name} {{"));
            for (variant, mut expression) in variants {
                rename_err_lib_expr(&mut expression);
                let value = enum_value(&expression, &name)?;
                lines.push(format!("        {variant} = {value},"));
            }
            lines.push("    }".to_owned());
        }
    }
    Ok(lines.join("\n"))
}

fn enum_value(expression: &Expr, owner: &str) -> Result<String> {
    if let Expr::Call(call) = expression {
        if let Expr::Path(path) = &*call.func {
            if path.path.is_ident(owner) && call.args.len() == 1 {
                return Ok(compact_tokens(call.args.first().expect("one argument")));
            }
        }
    }
    Ok(compact_tokens(expression))
}

fn scope_attributes(scope: &Scope) -> Vec<String> {
    scope_condition(scope)
        .map(|condition| vec![format!("    #[cfg({condition})]")])
        .unwrap_or_default()
}

fn scope_condition(scope: &Scope) -> Option<String> {
    match (&scope.feature, scope.test) {
        (None, false) => None,
        (Some(feature), false) => Some(format!("feature = \"{feature}\"")),
        (None, true) => Some("test".to_owned()),
        (Some(feature), true) => Some(format!("all(test, feature = \"{feature}\")")),
    }
}

fn conditional_declaration(scope: &Scope, condition: &str, declaration: &str) -> String {
    let condition = scope_condition(scope)
        .map(|scope| format!("all({scope}, {condition})"))
        .unwrap_or_else(|| condition.to_owned());
    format!("#[cfg({condition})]\n{declaration}")
}

fn item_section(name: &str, body: String) -> String {
    format!("{name}! {{\n{body}\n}}\n")
}

fn normalize_type(ty: &mut Type) {
    struct Normalizer;
    impl syn::visit_mut::VisitMut for Normalizer {
        fn visit_angle_bracketed_generic_arguments_mut(
            &mut self,
            arguments: &mut syn::AngleBracketedGenericArguments,
        ) {
            syn::visit_mut::visit_angle_bracketed_generic_arguments_mut(self, arguments);
            if arguments.args.trailing_punct() {
                arguments.args.pop_punct();
            }
        }

        fn visit_type_bare_fn_mut(&mut self, function: &mut syn::TypeBareFn) {
            syn::visit_mut::visit_type_bare_fn_mut(self, function);
            for argument in &mut function.inputs {
                argument.name = None;
            }
            if function.inputs.trailing_punct() {
                function.inputs.pop_punct();
            }
        }

        fn visit_type_path_mut(&mut self, path: &mut syn::TypePath) {
            syn::visit_mut::visit_type_path_mut(self, path);
            let Some(last) = path.path.segments.last().cloned() else {
                return;
            };
            let raw = path
                .path
                .segments
                .iter()
                .any(|segment| segment.ident == "raw");
            let option = last.ident == "Option"
                && path
                    .path
                    .segments
                    .iter()
                    .any(|segment| segment.ident == "option");
            if raw || option {
                path.qself = None;
                path.path.leading_colon = None;
                path.path.segments.clear();
                path.path.segments.push(last);
            }
        }

        fn visit_expr_lit_mut(&mut self, expression: &mut syn::ExprLit) {
            if let syn::Lit::Int(value) = &expression.lit {
                if !value.suffix().is_empty() {
                    if let Ok(replacement) = syn::parse_str::<syn::LitInt>(value.base10_digits()) {
                        expression.lit = syn::Lit::Int(replacement);
                    }
                }
            }
        }
    }
    syn::visit_mut::VisitMut::visit_type_mut(&mut Normalizer, ty);
}

fn rename_err_lib_expr(expression: &mut Expr) {
    struct Renamer;
    impl syn::visit_mut::VisitMut for Renamer {
        fn visit_path_mut(&mut self, path: &mut syn::Path) {
            syn::visit_mut::visit_path_mut(self, path);
            for segment in &mut path.segments {
                if segment.ident == "_bindgen_ty_1" {
                    segment.ident = syn::Ident::new("ErrLib", segment.ident.span());
                }
            }
        }
    }
    syn::visit_mut::VisitMut::visit_expr_mut(&mut Renamer, expression);
}

fn compact_tokens<T: ToTokens>(value: &T) -> String {
    let value = value.to_token_stream().to_string();
    value
        .replace(" :: ", "::")
        .replace(" < ", "<")
        .replace(" > ", ">")
        .replace(" >", ">")
        .replace(" ,", ",")
        .replace(" ;", ";")
        .replace("( ", "(")
        .replace(" )", ")")
        .replace("[ ", "[")
        .replace(" ]", "]")
        .replace("* const ", "*const ")
        .replace("* mut ", "*mut ")
        .replace("fn (", "fn(")
        .replace(" (", "(")
        .replace(" : ", ": ")
        .replace("- ", "-")
        .replace(",>", ">")
        .replace(",)", ")")
}

#[derive(Deserialize)]
struct CargoMessage {
    reason: String,
    #[serde(default)]
    package_id: String,
    out_dir: Option<PathBuf>,
}

fn find_bindings(root: &Path) -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    for features in ["rpk,mlkem,mldsa,slhdsa,prf,underscore-wildcards"] {
        let output = Command::new("cargo")
            .args([
                "build",
                "-p",
                "boring-sys",
                "--features",
                features,
                "--message-format=json-render-diagnostics",
            ])
            .current_dir(root)
            .output()
            .context("could not run cargo build for inventory bindings")?;
        let stdout = String::from_utf8(output.stdout)?;
        let mut path = None;
        for line in stdout.lines() {
            let Ok(message) = serde_json::from_str::<CargoMessage>(line) else {
                continue;
            };
            if message.reason == "build-script-executed"
                && message.package_id.contains("boring-sys")
            {
                path = message
                    .out_dir
                    .map(|directory| directory.join("bindings.rs"));
            }
        }
        let Some(path) = path.filter(|path| path.exists()) else {
            bail!(
                "cargo did not report boring-sys bindings for features {features} (exit status {}):\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        };
        result.push(path);
    }
    Ok(result)
}

fn find_include_path(bindings: &Path) -> Result<PathBuf> {
    let out = bindings
        .parent()
        .ok_or_else(|| anyhow!("bindings path has no parent"))?;
    let include = out.join("boringssl/include");
    if !include.join("openssl/base.h").exists() {
        bail!("BoringSSL headers not found under {}", include.display());
    }
    Ok(include)
}

fn metadata_yaml(config: &InventoryConfig, include: &Path, bindings: &Bindings) -> Result<String> {
    let base = fs::read_to_string(include.join("openssl/base.h"))?;
    let version = Regex::new(r"(?m)^#define BORINGSSL_API_VERSION (\d+)$")?
        .captures(&base)
        .and_then(|captures| captures.get(1))
        .ok_or_else(|| anyhow!("BORINGSSL_API_VERSION not found"))?
        .as_str()
        .parse::<u32>()?;
    if version != config.expected_api_version {
        bail!(
            "expected BoringSSL API version {}, found {version}",
            config.expected_api_version
        );
    }
    let mut result = String::from(
        "# @generated by boring-bindgen. Do not edit.\n\
         # Add direct boring-sys consumers and metadata overrides to\n\
         # boring-sys/ffi-inventory-config.yaml.\n",
    );
    result.push_str(&format!(
        "expected_api_version: {}\n\nheaders:\n",
        config.expected_api_version
    ));
    for header in &config.headers {
        result.push_str(&format!("  - {header}\n"));
    }
    let mut c_structs = bindings.structs.keys().cloned().collect::<BTreeSet<_>>();
    let mut c_unions = bindings.unions.keys().cloned().collect::<BTreeSet<_>>();
    for (name, kind) in &config.platform_types {
        match kind {
            PlatformType::PointerWidthUint | PlatformType::Typedef => {}
            PlatformType::Struct => {
                c_structs.insert(name.clone());
            }
            PlatformType::Union => {
                c_unions.insert(name.clone());
            }
        }
    }
    for (name, values) in [("c_structs", &c_structs), ("c_unions", &c_unions)] {
        result.push_str(&format!("\n{name}:\n"));
        for value in values {
            result.push_str(&format!("  - {value}\n"));
        }
    }
    Ok(result)
}

fn rust_sources(root: &Path) -> Result<Vec<PathBuf>> {
    fn visit(path: &Path, result: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                visit(&path, result)?;
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                result.push(path);
            }
        }
        Ok(())
    }
    let mut result = Vec::new();
    visit(root, &mut result)?;
    result.sort();
    Ok(result)
}

fn mask(source: &str, strings: bool) -> String {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut index = 0;
    let mut block_depth = 0usize;
    let mut line = false;
    let mut string = false;
    while index < bytes.len() {
        if line {
            if bytes[index] == b'\n' {
                line = false;
            } else {
                out[index] = b' ';
            }
            index += 1;
        } else if block_depth > 0 {
            if bytes[index..].starts_with(b"/*") {
                out[index] = b' ';
                out[index + 1] = b' ';
                block_depth += 1;
                index += 2;
            } else if bytes[index..].starts_with(b"*/") {
                out[index] = b' ';
                out[index + 1] = b' ';
                block_depth -= 1;
                index += 2;
            } else {
                if bytes[index] != b'\n' {
                    out[index] = b' ';
                }
                index += 1;
            }
        } else if string {
            if bytes[index] != b'\n' {
                out[index] = b' ';
            }
            if bytes[index] == b'\\' && index + 1 < bytes.len() {
                out[index + 1] = b' ';
                index += 2;
            } else {
                if bytes[index] == b'"' {
                    string = false;
                }
                index += 1;
            }
        } else if bytes[index..].starts_with(b"//") {
            out[index] = b' ';
            out[index + 1] = b' ';
            line = true;
            index += 2;
        } else if bytes[index..].starts_with(b"/*") {
            out[index] = b' ';
            out[index + 1] = b' ';
            block_depth = 1;
            index += 2;
        } else if strings && bytes[index] == b'"' {
            out[index] = b' ';
            string = true;
            index += 1;
        } else {
            index += 1;
        }
    }
    String::from_utf8(out).expect("masking preserves UTF-8")
}

fn apply_cfg(source: &str, features: &BTreeSet<String>, testing: bool) -> Result<String> {
    let cfg_code = mask(source, false);
    let item_code = mask(source, true);
    let mut result = item_code.into_bytes();
    for (start, attribute_end, expression) in cfg_attributes(&cfg_code)? {
        if !eval_cfg(&expression, features, testing)? {
            let end = rust_item_end(&String::from_utf8_lossy(&result), attribute_end);
            for byte in &mut result[start..end] {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
        }
    }
    Ok(String::from_utf8(result).expect("masking preserves UTF-8"))
}

fn cfg_attributes(code: &str) -> Result<Vec<(usize, usize, String)>> {
    let pattern = Regex::new(r"#\s*\[\s*cfg\s*\(")?;
    let mut result = Vec::new();
    let mut offset = 0;
    while let Some(found) = pattern.find_at(code, offset) {
        let mut cursor = found.end();
        let start_expression = cursor;
        let mut depth = 1usize;
        let mut in_string = false;
        let mut escaped = false;
        for byte in code.as_bytes().iter().copied().skip(cursor) {
            cursor += 1;
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
            } else if byte == b'"' {
                in_string = true;
            } else if byte == b'(' {
                depth += 1;
            } else if byte == b')' {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
        }
        let expression = code[start_expression..cursor - 1].to_owned();
        while code
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        if code.as_bytes().get(cursor) != Some(&b']') {
            bail!("unterminated cfg attribute");
        }
        result.push((found.start(), cursor + 1, expression));
        offset = cursor + 1;
    }
    Ok(result)
}

fn rust_item_end(code: &str, attribute_end: usize) -> usize {
    let bytes = code.as_bytes();
    let mut cursor = attribute_end;
    loop {
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'#') {
            break;
        }
        let Some(mut bracket) = code[cursor..].find('[').map(|value| cursor + value + 1) else {
            break;
        };
        let mut depth = 1usize;
        while bracket < bytes.len() && depth > 0 {
            match bytes[bracket] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {}
            }
            bracket += 1;
        }
        cursor = bracket;
    }
    let semicolon = code[cursor..].find(';').map(|value| cursor + value);
    let brace = code[cursor..].find('{').map(|value| cursor + value);
    if semicolon.is_some_and(|semicolon| brace.is_none_or(|brace| semicolon < brace)) {
        return semicolon.expect("checked") + 1;
    }
    let Some(brace) = brace else {
        return code.len();
    };
    let mut depth = 0usize;
    for (index, byte) in bytes.iter().copied().enumerate().skip(brace) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

fn eval_cfg(expression: &str, features: &BTreeSet<String>, testing: bool) -> Result<bool> {
    let expression = expression.trim();
    if expression == "test" {
        return Ok(testing);
    }
    let feature = Regex::new(r#"^feature\s*=\s*"([^"]+)"$"#)?;
    if let Some(captures) = feature.captures(expression) {
        return Ok(features.contains(&captures[1]));
    }
    for operator in ["all", "any"] {
        if let Some(inner) = expression
            .strip_prefix(&format!("{operator}("))
            .and_then(|value| value.strip_suffix(')'))
        {
            let values = split_cfg_args(inner)
                .into_iter()
                .map(|value| eval_cfg(value, features, testing))
                .collect::<Result<Vec<_>>>()?;
            return Ok(if operator == "all" {
                values.into_iter().all(|value| value)
            } else {
                values.into_iter().any(|value| value)
            });
        }
    }
    if let Some(inner) = expression
        .strip_prefix("not(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(!eval_cfg(inner, features, testing)?);
    }
    Ok(true)
}

fn split_cfg_args(value: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut string = false;
    let mut escaped = false;
    for (index, byte) in value.bytes().enumerate() {
        if string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                string = false;
            }
        } else {
            match byte {
                b'"' => string = true,
                b'(' => depth += 1,
                b')' => depth -= 1,
                b',' if depth == 0 => {
                    result.push(value[start..index].trim());
                    start = index + 1;
                }
                _ => {}
            }
        }
    }
    result.push(value[start..].trim());
    result
}
