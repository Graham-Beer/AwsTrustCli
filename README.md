# awstrustctl


Small CLI to manage `sts:ExternalId` entries in IAM role trust policies.


## Build


```
go mod tidy
go build -o awstrustctl .
```


## Usage


Add external IDs (comma-separated):


```
./awstrustctl update-role --role-name MyRole --external-id id1,id2
```


Remove IDs:


```
./awstrustctl update-role --role-name MyRole --external-id id1,id2 --remove
```


Dry-run and show colored diff:


```
./awstrustctl update-role --role-name MyRole --external-id id1 --dry-run --diff --color
```