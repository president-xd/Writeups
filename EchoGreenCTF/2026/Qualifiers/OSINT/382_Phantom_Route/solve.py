from PIL import Image
im = Image.open('files/corridor-capture.jpg')
im.crop((1520, 2520, 1720, 2720)).resize((800, 800), Image.LANCZOS).save('sign.png')  # VMS: 西沙屯桥至楼自庄桥 行驶畅通
print('TAS{CN_G_6}')
