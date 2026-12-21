# Silent Mural: mural identified (Google Lens) as 百子图 at Beijing Subway Line 7 Baiziwan station.
# Fetch coordinates from Wikidata (same as OSM node 3369459845) and format the flag.
import requests
r = requests.get("https://www.wikidata.org/w/api.php",
                 params={"action": "wbgetclaims", "entity": "Q18657528", "property": "P625", "format": "json"}, timeout=20)
v = r.json()["claims"]["P625"][0]["mainsnak"]["datavalue"]["value"]
lat, lon = v["latitude"], v["longitude"]
print(f"TAS{{{'E' if lon>=0 else 'W'}{abs(lon):.3f}_{'N' if lat>=0 else 'S'}{abs(lat):.3f}}}")
