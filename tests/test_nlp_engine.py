# Unit tests for backend/nlp_engine/
#
# Test cases:
#   - preprocessor strips HTML tags correctly
#   - preprocessor truncates text to max token limit
#   - distilbert_classifier returns a label and confidence in [0, 1]
#   - sentence_encoder returns an embedding of the correct dimension
