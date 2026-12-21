# Ghost Station (381) - reproduce the identification.
# Photo: Shell site, "All supermarket Fuel Docket save 4c per Litre", U-Haul trailers, Melbourne (VIC) streetscape.
# 1) Shell retail locator -> non-Reddy-Express (dealer) Shell sites in Melbourne (dealers accept all supermarket dockets)
# 2) U-Haul Australia agent list -> Shell sites that hire U-Haul trailers (trailer with U-HAUL sign in photo)
# 3) Intersection of both: SHELL GLEN WAVERLEY; verified on Google Street View (Feb 2025) at High St Rd / Gallaghers Rd:
#    same double-storey house with pillars (NW corner) and red-brick building + picnic tables (NE corner).
import requests
S = requests.Session(); S.headers['User-Agent'] = 'Mozilla/5.0'
r = S.get('https://shellretaillocator.geoapp.me/api/v2/locations/within_bounds',
          params={'sw[]': [-38.3, 144.5], 'ne[]': [-37.5, 145.5], 'autoload': 'true', 'format': 'json', 'locale': 'en_AU'}, timeout=60)
dealers = {l['name']: l for l in r.json()['locations'] if 'REDDY' not in l['name']}
uh = S.get('https://www.trailerrentals.com.au/location/near-by-results', params={'postcode': '3150', 'suburb': ''}, timeout=60).text
print('U-Haul lists Glen Waverley Shell:', 'Glen Waverley Shell' in uh, '| 203 Gallaghers Road' in uh or '203 Gallaghers Road' in uh)
l = dealers['SHELL GLEN WAVERLEY']; print(l['name'], l['address'], l['city'], l['postcode'], l['lat'], l['lng'])
print('Flag:', 'TAS{203_GALLAGHERS_RD_GLEN_WAVERLEY_4C}')
