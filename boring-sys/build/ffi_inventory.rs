use crate::config::Config;
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use syn::{Expr, Fields, ForeignItem, Item, Meta, Type};

include!("ffi_items_macros.rs");
include!("../generated/ffi_inventory_config.rs");
include!("../generated/ffi_items.rs");

pub(crate) fn configure_bindgen(mut builder: bindgen::Builder) -> bindgen::Builder {
    for name in PLATFORM_TYPE_OVERRIDES {
        builder = builder.blocklist_type(format!("^{name}$"));
    }
    builder
}

pub(crate) fn validate_bindgen(config: &Config, source: &[u8]) -> Result<(), String> {
    let platform_source =
        fs::read_to_string(config.manifest_dir.join("generated/ffi_platform_types.rs"))
            .map_err(|error| format!("could not read generated platform types: {error}"))?;
    let source = std::str::from_utf8(source)
        .map_err(|error| format!("bindgen output was not UTF-8: {error}"))?;
    let observed = Bindings::parse(&format!("{platform_source}\n{source}"), config)?;
    let expected = Expected::collect(config)?;
    let mut differences = BTreeMap::new();

    for (name, form) in expected.functions {
        record_difference(
            &mut differences,
            format!("function {name}"),
            form,
            observed.functions.get(&name).map(signature_form),
        );
    }
    for (name, form) in expected.types {
        record_difference(
            &mut differences,
            format!("type {name}"),
            form,
            observed.type_form(&name),
        );
    }
    for name in expected.enums {
        let form = format!("enum {name}");
        let actual = observed
            .structs
            .contains_key(&name)
            .then_some(form.clone())
            .or_else(|| observed.type_form(&name));
        record_difference(&mut differences, format!("enum {name}"), form, actual);
    }
    for ((owner, variant), form) in expected.variants {
        let actual = observed
            .associated_constants
            .get(&owner)
            .and_then(|constants| constants.get(&variant))
            .cloned()
            .map(|value| {
                format!(
                    "const {owner}::{variant} = {}",
                    expression_form(value, Some(&owner))
                )
            });
        record_difference(
            &mut differences,
            format!("enum variant {owner}::{variant}"),
            form,
            actual,
        );
    }
    for (name, form) in expected.constants {
        let actual = observed
            .constants
            .get(&name)
            .cloned()
            .map(|(ty, value)| constant_form(&name, ty, value));
        record_difference(&mut differences, format!("constant {name}"), form, actual);
    }

    for (item, (expected, observed)) in differences {
        println!(
            "cargo:warning=boring-sys FFI inventory: {item}: expected `{expected}`, observed {}",
            observed
                .map(|value| format!("`{value}`"))
                .unwrap_or_else(|| "<missing>".to_owned())
        );
    }
    Ok(())
}

#[derive(Default)]
struct Expected {
    functions: BTreeMap<String, String>,
    types: BTreeMap<String, String>,
    enums: BTreeSet<String>,
    variants: BTreeMap<(String, String), String>,
    constants: BTreeMap<String, String>,
}

impl Expected {
    fn collect(config: &Config) -> Result<Self, String> {
        let mut expected = Self::default();

        macro_rules! collect_function {
            ($(#[cfg($cfg:meta)])? fn $name:ident $args:tt $(-> $ret:ty)?;) => {
                if inventory_cfg_active(stringify!($($cfg)?), config)? {
                    let ty: Type = syn::parse_str(stringify!(unsafe extern "C" fn $args $(-> $ret)?))
                        .map_err(|error| format!("could not parse expected function {}: {error}", stringify!($name)))?;
                    expected.functions.insert(
                        stringify!($name).to_owned(),
                        bare_function_form(stringify!($name), ty)?,
                    );
                }
            };
        }
        foreach_function_sig!(collect_function);

        macro_rules! collect_struct {
            ($(#[cfg($cfg:meta)])? struct $name:ident { $($field:ident: $ty:ty),* }) => {
                if inventory_cfg_active(stringify!($($cfg)?), config)? {
                    let item: syn::ItemStruct = syn::parse_str(stringify!(struct $name { $($field: $ty),* }))
                        .map_err(|error| format!("could not parse expected struct {}: {error}", stringify!($name)))?;
                    expected.types.insert(stringify!($name).to_owned(), struct_item_form(&item, false));
                }
            };
        }
        foreach_struct!(collect_struct);

        macro_rules! collect_opaque {
            ($(#[cfg($cfg:meta)])? struct $name:ident;) => {
                if inventory_cfg_active(stringify!($($cfg)?), config)? {
                    expected.types.insert(
                        stringify!($name).to_owned(),
                        format!("struct {};", stringify!($name)),
                    );
                }
            };
        }
        foreach_opaque!(collect_opaque);

        macro_rules! collect_alias {
            ($(#[cfg($cfg:meta)])? type $name:ident = $ty:ty;) => {
                if inventory_cfg_active(stringify!($($cfg)?), config)? {
                    let ty: Type = syn::parse_str(stringify!($ty))
                        .map_err(|error| format!("could not parse expected alias {}: {error}", stringify!($name)))?;
                    expected.types.insert(stringify!($name).to_owned(), alias_form(stringify!($name), ty));
                }
            };
        }
        foreach_alias!(collect_alias);

        macro_rules! collect_enum {
            ($(#[cfg($cfg:meta)])? enum $name:ident { $($variant:ident = $value:expr),* }) => {
                if inventory_cfg_active(stringify!($($cfg)?), config)? {
                    let owner = stringify!($name).to_owned();
                    expected.enums.insert(owner.clone());
                    $(
                        let variant = stringify!($variant).to_owned();
                        let value: Expr = syn::parse_str(stringify!($value))
                            .map_err(|error| format!("could not parse expected enum variant {}::{}: {error}", owner, variant))?;
                        let value = expression_form(value, Some(&owner));
                        expected.variants.insert(
                            (owner.clone(), variant.clone()),
                            format!("const {owner}::{variant} = {value}"),
                        );
                    )*
                }
            };
        }
        foreach_enum!(collect_enum);
        foreach_typedef_enum!(collect_enum);

        macro_rules! collect_constant {
            ($(#[cfg($cfg:meta)])? const $name:ident: $ty:ty = $value:expr;) => {
                if inventory_cfg_active(stringify!($($cfg)?), config)? {
                    let ty: Type = syn::parse_str(stringify!($ty))
                        .map_err(|error| format!("could not parse expected constant type {}: {error}", stringify!($name)))?;
                    let value: Expr = syn::parse_str(stringify!($value))
                        .map_err(|error| format!("could not parse expected constant value {}: {error}", stringify!($name)))?;
                    expected.constants.insert(
                        stringify!($name).to_owned(),
                        constant_form(stringify!($name), ty, value),
                    );
                }
            };
        }
        foreach_constant!(collect_constant);

        Ok(expected)
    }
}

#[derive(Default)]
struct Bindings {
    functions: BTreeMap<String, syn::Signature>,
    structs: BTreeMap<String, syn::ItemStruct>,
    aliases: BTreeMap<String, Type>,
    constants: BTreeMap<String, (Type, Expr)>,
    associated_constants: BTreeMap<String, BTreeMap<String, Expr>>,
}

impl Bindings {
    fn parse(source: &str, config: &Config) -> Result<Self, String> {
        let file = syn::parse_file(source)
            .map_err(|error| format!("could not parse generated bindings: {error}"))?;
        let mut result = Self::default();
        for item in file.items {
            if !attributes_active(item_attrs(&item), config)? {
                continue;
            }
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
                Item::Type(item) => {
                    result.aliases.insert(item.ident.to_string(), *item.ty);
                }
                Item::Const(item) => {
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

    fn type_form(&self, name: &str) -> Option<String> {
        self.structs
            .get(name)
            .map(|item| struct_item_form(item, true))
            .or_else(|| {
                self.aliases
                    .get(name)
                    .cloned()
                    .map(|ty| alias_form(name, ty))
            })
    }
}

pub(crate) fn warn_api_version(include_path: &Path) -> Result<(), String> {
    let path = include_path.join("openssl/base.h");
    let source = fs::read_to_string(&path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let observed = source.lines().find_map(|line| {
        line.strip_prefix("#define BORINGSSL_API_VERSION ")
            .map(str::trim)
    });
    if observed != Some(EXPECTED_API_VERSION) {
        println!(
            "cargo:warning=boring-sys FFI inventory: BORINGSSL_API_VERSION: expected `{}`, observed {}",
            EXPECTED_API_VERSION,
            observed
                .map(|value| format!("`{value}`"))
                .unwrap_or_else(|| "<missing>".to_owned())
        );
    }
    Ok(())
}

fn record_difference(
    differences: &mut BTreeMap<String, (String, Option<String>)>,
    item: String,
    expected: String,
    observed: Option<String>,
) {
    if observed.as_deref() != Some(expected.as_str()) {
        differences.insert(item, (expected, observed));
    }
}

fn item_attrs(item: &Item) -> &[syn::Attribute] {
    match item {
        Item::ForeignMod(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Const(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        _ => &[],
    }
}

fn attributes_active(attrs: &[syn::Attribute], config: &Config) -> Result<bool, String> {
    for attr in attrs {
        if attr.path().is_ident("cfg") {
            let meta = attr
                .parse_args::<Meta>()
                .map_err(|error| format!("invalid generated binding cfg: {error}"))?;
            if !cfg_active(&meta, config)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn inventory_cfg_active(cfg: &str, config: &Config) -> Result<bool, String> {
    if cfg.is_empty() {
        Ok(true)
    } else {
        let meta = syn::parse_str::<Meta>(cfg)
            .map_err(|error| format!("invalid inventory cfg `{cfg}`: {error}"))?;
        cfg_active(&meta, config)
    }
}

fn cfg_active(meta: &Meta, config: &Config) -> Result<bool, String> {
    match meta {
        Meta::Path(path) if path.is_ident("test") => Ok(true),
        Meta::NameValue(value) if value.path.is_ident("feature") => Ok(meta_string(value)?
            .as_deref()
            .is_some_and(|feature| feature_active(feature, config))),
        Meta::NameValue(value) if value.path.is_ident("target_pointer_width") => {
            Ok(meta_string(value)?.as_deref() == Some(config.target_pointer_width.as_str()))
        }
        Meta::List(list)
            if list.path.is_ident("all")
                || list.path.is_ident("any")
                || list.path.is_ident("not") =>
        {
            let values = list
                .parse_args_with(
                    syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated,
                )
                .map_err(|error| format!("invalid inventory cfg: {error}"))?;
            if list.path.is_ident("all") {
                for value in &values {
                    if !cfg_active(value, config)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            } else if list.path.is_ident("any") {
                for value in &values {
                    if cfg_active(value, config)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            } else if values.len() == 1 {
                Ok(!cfg_active(values.first().expect("one cfg"), config)?)
            } else {
                Err("inventory not() cfg must have one argument".to_owned())
            }
        }
        _ => Err(format!("unsupported inventory cfg `{}`", compact(meta))),
    }
}

fn meta_string(value: &syn::MetaNameValue) -> Result<Option<String>, String> {
    let Expr::Lit(value) = &value.value else {
        return Err("inventory cfg value is not a string".to_owned());
    };
    let syn::Lit::Str(value) = &value.lit else {
        return Err("inventory cfg value is not a string".to_owned());
    };
    Ok(Some(value.value()))
}

fn feature_active(feature: &str, config: &Config) -> bool {
    match feature {
        "credential" => config.features.credential || config.features.rpk,
        "fips" => config.features.fips,
        "mldsa" => config.features.mldsa,
        "mlkem" => config.features.mlkem,
        "prf" => config.features.prf,
        "rpk" => config.features.rpk,
        "slhdsa" => config.features.slhdsa,
        "underscore-wildcards" => config.features.underscore_wildcards,
        _ => false,
    }
}

fn signature_form(signature: &syn::Signature) -> String {
    let mut arguments = signature
        .inputs
        .iter()
        .filter_map(|argument| match argument {
            syn::FnArg::Typed(argument) => Some(type_form((*argument.ty).clone())),
            syn::FnArg::Receiver(_) => None,
        })
        .collect::<Vec<_>>();
    if signature.variadic.is_some() {
        arguments.push("...".to_owned());
    }
    let output = match &signature.output {
        syn::ReturnType::Default => String::new(),
        syn::ReturnType::Type(_, ty) => format!(" -> {}", type_form((**ty).clone())),
    };
    format!("fn {}({}){output};", signature.ident, arguments.join(", "))
}

fn bare_function_form(name: &str, ty: Type) -> Result<String, String> {
    let Type::BareFn(function) = ty else {
        return Err(format!(
            "expected function {name} is not a bare function type"
        ));
    };
    let mut arguments = function
        .inputs
        .into_iter()
        .map(|argument| type_form(argument.ty))
        .collect::<Vec<_>>();
    if function.variadic.is_some() {
        arguments.push("...".to_owned());
    }
    let output = match function.output {
        syn::ReturnType::Default => String::new(),
        syn::ReturnType::Type(_, ty) => format!(" -> {}", type_form(*ty)),
    };
    Ok(format!("fn {name}({}){output};", arguments.join(", ")))
}

fn struct_item_form(item: &syn::ItemStruct, public_only: bool) -> String {
    let representation = public_only
        .then(|| nonstandard_repr(&item.attrs))
        .flatten()
        .map(|repr| format!("#[repr({repr})] "))
        .unwrap_or_default();
    let Fields::Named(fields) = &item.fields else {
        return format!("{representation}struct {};", item.ident);
    };
    let fields = fields
        .named
        .iter()
        .filter(|field| !public_only || matches!(field.vis, syn::Visibility::Public(_)))
        .map(|field| {
            format!(
                "{}: {}",
                field.ident.as_ref().expect("named field"),
                type_form(field.ty.clone())
            )
        })
        .collect::<Vec<_>>();
    if fields.is_empty() {
        format!("{representation}struct {};", item.ident)
    } else {
        format!(
            "{representation}struct {} {{ {} }}",
            item.ident,
            fields.join(", ")
        )
    }
}

fn nonstandard_repr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| {
        let Meta::List(repr) = &attr.meta else {
            return None;
        };
        if !repr.path.is_ident("repr") {
            return None;
        }
        let arguments = compact(&repr.tokens);
        (arguments != "C").then_some(arguments)
    })
}

fn alias_form(name: &str, ty: Type) -> String {
    format!("type {name} = {};", type_form(ty))
}

fn constant_form(name: &str, ty: Type, value: Expr) -> String {
    format!(
        "const {name}: {} = {};",
        type_form(ty),
        expression_form(value, None)
    )
}

fn type_form(mut ty: Type) -> String {
    normalize_type(&mut ty);
    compact(&ty)
}

fn expression_form(mut expression: Expr, enum_owner: Option<&str>) -> String {
    normalize_expression(&mut expression);
    if let (Some(owner), Expr::Call(call)) = (enum_owner, &expression) {
        if let Expr::Path(path) = &*call.func {
            if path.path.is_ident(owner) && call.args.len() == 1 {
                return compact(call.args.first().expect("one enum value"));
            }
        }
    }
    compact(&expression)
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
            if path.qself.is_none()
                && path.path.segments.len() == 1
                && last.ident == "_bindgen_ty_1"
            {
                path.path.segments.last_mut().expect("one segment").ident =
                    syn::Ident::new("ErrLib", last.ident.span());
                return;
            }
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
            normalize_integer_literal(expression);
        }
    }
    syn::visit_mut::VisitMut::visit_type_mut(&mut Normalizer, ty);
}

fn normalize_expression(expression: &mut Expr) {
    struct Normalizer;
    impl syn::visit_mut::VisitMut for Normalizer {
        fn visit_path_mut(&mut self, path: &mut syn::Path) {
            syn::visit_mut::visit_path_mut(self, path);
            if path.segments.len() == 1 && path.is_ident("_bindgen_ty_1") {
                let span = path.segments[0].ident.span();
                path.segments[0].ident = syn::Ident::new("ErrLib", span);
            }
        }

        fn visit_expr_lit_mut(&mut self, expression: &mut syn::ExprLit) {
            normalize_integer_literal(expression);
        }
    }
    syn::visit_mut::VisitMut::visit_expr_mut(&mut Normalizer, expression);
}

fn normalize_integer_literal(expression: &mut syn::ExprLit) {
    if let syn::Lit::Int(value) = &expression.lit {
        if !value.suffix().is_empty() {
            if let Ok(replacement) = syn::parse_str::<syn::LitInt>(value.base10_digits()) {
                expression.lit = syn::Lit::Int(replacement);
            }
        }
    }
}

fn compact<T: ToTokens>(value: &T) -> String {
    value
        .to_token_stream()
        .to_string()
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
