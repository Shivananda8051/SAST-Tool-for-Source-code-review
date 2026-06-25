from rest_framework.decorators import api_view
from rest_framework.response import Response
from pymongo import MongoClient
from analyzer.parser import parse_code, detect_language

client = MongoClient('mongodb://localhost:27017/')
db = client['ide_analyzer']

@api_view(['POST'])
def analyze_code_view(request):
    code = request.data.get('code', '')
    if not code:
        return Response({"error": "No code provided"}, status=400)

    language = detect_language(code)
    parse_result = parse_code(code, language)

    # Save to DB
    db.records.insert_one({
        "code": code,
        "language": language,
        "result": parse_result
    })

    return Response({
        "message": "Code analyzed and saved",
        "language": language,
        "result": parse_result
    })
