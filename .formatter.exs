# The `check` DSL macro (Vouch.Profile) reads best without parentheses, like
# Phoenix's `plug`. Export it so apps that `import_deps: [:vouch]` inherit the
# same paren-free style.
locals_without_parens = [check: 1, check: 2]

[
  inputs: ["{mix,.formatter}.exs", "{config,lib,test}/**/*.{ex,exs}"],
  locals_without_parens: locals_without_parens,
  export: [locals_without_parens: locals_without_parens]
]
