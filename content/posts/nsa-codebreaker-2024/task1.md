---
Title: Task 1
_build:
    list: never
---

**Points:** 9

### Description

> Aaliyah is showing you how Intelligence Analysts work. She pulls up a piece of intelligence she thought was interesting. It shows that APTs are interested in acquiring hardware tokens used for accessing DIB networks. Those are generally controlled items, how could the APT get a hold of one of those?<br><br>
DoD sometimes sends copies of procurement records for controlled items to the NSA for analysis. Aaliyah pulls up the records but realizes it’s in a file format she’s not familiar with. Can you help her look for anything suspicious?<br><br>
If DIB companies are being actively targeted by an adversary the NSA needs to know about it so they can help mitigate the threat.<br><br>
Help Aaliyah determine the outlying activity in the dataset given<br><br>
Downloads:
> - DoD procurement records (shipping.db)<br>
>
> Prompt:
> - Provide the order id associated with the order most likely to be fraudulent.

### Solution

First thing to check is what kind of db file this is.

```console
cobra@arch:~/codebreaker/task1$ file shipping.db
```

```
shipping.db: Zip data (MIME type "application/vnd.oasis.O"?)
```

Since its zip data, we can start by unzipping it.

```console
cobra@arch:~/codebreaker/task1$ mkdir shipping
```

```console
cobra@arch:~/codebreaker/task1$ unzip -d shipping shipping.db
```

Looking at the files in there, we can see that is an OASIS Open Document which is what the MIME type was referring to.

```console
cobra@arch:~/codebreaker/task1/shipping$ cat manifest.rdf 
```

```xml
<?xml version="1.0" encoding="utf-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="styles.xml">
    <rdf:type rdf:resource="http://docs.oasis-open.org/ns/office/1.2/meta/odf#StylesFile"/>
  </rdf:Description>
  <rdf:Description rdf:about="">
    <ns0:hasPart xmlns:ns0="http://docs.oasis-open.org/ns/office/1.2/meta/pkg#" rdf:resource="styles.xml"/>
  </rdf:Description>
  <rdf:Description rdf:about="content.xml">
    <rdf:type rdf:resource="http://docs.oasis-open.org/ns/office/1.2/meta/odf#ContentFile"/>
  </rdf:Description>
  <rdf:Description rdf:about="">
    <ns0:hasPart xmlns:ns0="http://docs.oasis-open.org/ns/office/1.2/meta/pkg#" rdf:resource="content.xml"/>
  </rdf:Description>
  <rdf:Description rdf:about="">
    <rdf:type rdf:resource="http://docs.oasis-open.org/ns/office/1.2/meta/pkg#Document"/>
  </rdf:Description>
</rdf:RDF>
```

We can open this format in LibreOffice. It does prompt to repair the file at first, but succesfully loads after doing this.

![image](../images/1.png)

The file is basically a spreadsheet of all the orders.

The most noticable thing here is that all the orders use the same company information with only the date and order number changing. Since we're looking for outlying activity, we can search for orders from the same company that have different information.

Since LibreOffice opened the spreadsheet with Writer, we can't apply any formulas, so to do that we would need to transfer the data to LibreOffice Calc, Google Sheets, Excel, etc. 

However, if we explore the unzipped data further, we can see that all the spreadsheet data is stored in `content.xml`. So, we can just write a Python script to parse it.

Python has [built-in XML processing modules](https://docs.python.org/3/library/xml.html) that we can use.

All we need to do is iterate through every row of the table and aggregate them all into one list, not including the order IDs and dates since we only care about variations in company information. Once we have a list of orders, we can convert the list to set to remove any duplicates, resulting in a list of all companies associated with every order.

We can also output all orders to a CSV file for easier reading.

```python
import xml.etree.ElementTree as ET

tree = ET.parse('shipping/content.xml')
root = tree.getroot()

namespaces = {
    'office': 'urn:oasis:names:tc:opendocument:xmlns:office:1.0',
    'table': 'urn:oasis:names:tc:opendocument:xmlns:table:1.0',
    'text': 'urn:oasis:names:tc:opendocument:xmlns:text:1.0'
}

tables = root.findall('.//table:table', namespaces)

orderers = []

with open('./all_orders.csv', 'w') as output_file:
    for table in tables:
        table_name = table.get('{urn:oasis:names:tc:opendocument:xmlns:table:1.0}name')
        
        for row in table.findall('table:table-row', namespaces):
            row_values = []
            
            for cell in row.findall('table:table-cell', namespaces):
                p_elements = cell.findall('text:p', namespaces)
                cell_value = ''.join([p.text for p in p_elements if p.text])
                row_values.append(cell_value)
            
            output_file.write(','.join(row_values) + '\n')
            orderers.append(','.join(row_values[:-2]))

orderers = set(orderers)

for orderer in orderers:
    print(orderer)
```

```console
cobra@arch:~/codebreaker/task1$ python solve.py
```

```
Titan Aerospace Systems,892 Collins Island, Yoderfort, CT 11532,Nicholas Clark,###-###-8824,nicholasc@titanaerospace.systems,Sharon Brown,###-###-0320,sharonb@titanaerospace.systems
Williams Jackson International,85141 Wilson Skyway, West Jacquelineburgh, TX 16674,Hailey Mills,###-###-0400,mills.hailey@williamsjackson.org,Jason Oneill,###-###-1291,oneill.jason@williamsjackson.org
Vanguard Technologies,0565 Fowler Cove Suite 052, Port James, OR 72033,Matthew Gray,###-###-2401,matthewg@vanguardtechnologies.ltd,Jane Hampton,###-###-8270,janeh@vanguardtechnologies.ltd
Springfield Defense Laboratories,75395 Jones Fields, East Randyside, MN 12403,Karen Parker,###-###-3347,karen.parker@springfieldlab.org,Renee Wells,###-###-8988,renee.wells@springfieldlab.org
Phoenix Tactical Innovations,7929 William Causeway, Port Kimberly, DE 80669,Jeffrey Barnes,###-###-5820,jeffreyb@pti.biz,Jennifer Hansen,###-###-3393,jenniferh@pti.biz
Cerberus Defense Solutions,595 David Springs, West Charlesville, SC 36646,Eric Jones,###-###-4059,jones.eric@cerberussol.com,Linda Smith,###-###-0319,smith.linda@cerberussol.com
Guardian Armaments,1780 Brian Knoll Suite 957, Port Gregory, NE 13381,Joy Richardson,###-###-7610,joy_42074@guard.ar,Jasper Wright,###-###-9691,jasper_03038@guard.ar
Aerospace Dynamics,Unit 1932 Box 0996, DPO AA 92849,Dawn Jackson,###-###-5604,jackson.dawn@aerospacedyn.com,Mark Drake,###-###-7582,drake.mark@aerospacedyn.com
Atlas Strategic Systems,650 Johnathan Brooks, Paigeshire, NH 27360,Howard Hernandez,###-###-7747,hernandez.howard@atlassys.llc,Lauren Alvarez,###-###-3901,alvarez.lauren@atlassys.llc
Guardian Armaments,PSC 9018, Box 4767, APO AP 63208,Joy Richardson,###-###-7610,joy_42074@guard.ar,Jasper Wright,###-###-9691,jasper_03038@guard.ar
Terraform Industries,5745 Nancy Springs, South Randy, HI 92772,David Summers,###-###-8114,david_51907@terraformind.com,Michael May,###-###-3182,michael_17729@terraformind.com
Sentinel Security Group,17537 John Meadows, Robertsport, AR 46947,Carrie Johnson,###-###-5484,cjohnson87780@sentinelgroup.consulting,Whitney Moreno,###-###-9858,wmoreno40730@sentinelgroup.consulting
Aegis Defense Solutions,86228 Thornton Expressway, New Carolynborough, IA 28111,Molly Hunt,###-###-9572,molly_01366@aegissolutions.ltd,Veronica Hammond,###-###-2697,veronica_84683@aegissolutions.ltd
Ironclad Defense Technologies,734 Snyder Ranch, Butlerborough, IA 65637,Mr. Carlos Norton,###-###-4688,mr.c@ironcladdefense.tech,Wendy Murphy,###-###-3451,wendym@ironcladdefense.tech
```

Looking at the list of companies, one company is listed twice, Guardian Armaments.

Here's the two entries.

```
Guardian Armaments,1780 Brian Knoll Suite 957, Port Gregory, NE 13381,Joy Richardson,###-###-7610,joy_42074@guard.ar,Jasper Wright,###-###-9691,jasper_03038@guard.ar
```

```
Guardian Armaments,PSC 9018, Box 4767, APO AP 63208,Joy Richardson,###-###-7610,joy_42074@guard.ar,Jasper Wright,###-###-9691,jasper_03038@guard.ar
```

The only difference between these is the addresses. If we search through the spreadsheet for each of these addresses, we can see that the first address is used for all orders except a single order where the second entry's address is used. So, that order must be fradualent.

So, we can submit the order ID `GUA0533770`.

### Result

> Great Work! That order does look fishy...
