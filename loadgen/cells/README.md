# Loading a deployment with several cells

[`cells.conf`](cells.conf) shows the keys a deployment with several cells adds to a loadgen configuration. It is a
fragment: each block is merged into the configuration of the role it is marked for. A configuration that names no
cells and no issuer address behaves as before.

| Key | Role | What it does |
|---|---|---|
| `population.cells` | all | The share of the population in each cell. A user's cell is a function of the plan and the user's id. |
| `seed.cells` | `seed` | The database of each cell, in place of `seed.auth`. Exactly one of the two is given, and the ids match `population.cells`. |
| `targets.issuer-url` | all but `antifraud` | The issuer address served by `edge`. OIDC calls go there in place of `auth-url`. |
| `sut-stats.databases` | `coordinator` | One entry per cell database; the report shows each under its name. |

The seeder writes the rows of a user straight into the database of the user's cell and the cell into central's
directory row, so the cells have to be registered in central under the same ids before the campaign starts. A warm
refresh token is issued under the routing key of its cell, which is what the edge routes a refresh by.

Not covered yet (see https://github.com/versolauth/versola/issues/1080): results per cell in the report, moves and
drains during a run, an outage of a cell, traffic from several edge sites.
