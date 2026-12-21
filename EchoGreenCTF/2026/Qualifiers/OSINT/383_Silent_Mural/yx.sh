f=$1
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"
id=$(curl -s -m 30 -A "$UA" -F "upfile=@$f;type=image/jpeg" 'https://yandex.com/images/search?rpt=imageview&format=json&request=%7B%22blocks%22%3A%5B%7B%22block%22%3A%22b-page_type_search-by-image__link%22%7D%5D%7D' | grep -o '"cbirId":"[^"]*"' | cut -d'"' -f4)
echo "id=$id"
curl -s -m 30 -A "$UA" "https://yandex.com/images/search?cbir_id=$(echo $id|sed 's#/#%2F#')&rpt=imageview&cbir_page=sites" -o out_$2.html
py -c "
import re,html
s=html.unescape(open('out_$2.html',encoding='utf8').read())
for m in sorted(set(re.findall(r'\"title\":\"([^\"]{5,200})\"',s))): print(m)
"
