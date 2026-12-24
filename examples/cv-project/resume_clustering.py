from pyspark.sql import SparkSession
from pyspark.sql.functions import col, regexp_replace, substring, lower, explode
from pyspark.ml.feature import Tokenizer, StopWordsRemover, HashingTF, IDF
from pyspark.ml.clustering import KMeans
from pyspark.ml import Pipeline
from pyspark.ml.evaluation import ClusteringEvaluator
from pyspark.ml.tuning import TrainValidationSplit, ParamGridBuilder
import matplotlib.pyplot as plt


# Start Spark session
spark = SparkSession.builder \
    .appName("Resume Clustering Project") \
    .getOrCreate()

# Load the resume dataset
raw_df = spark.read.csv(
    "data/CV docs/Resume/Resume.csv",
    header=True,
    inferSchema=True
)


# Show a small preview of the dataset after removing HTML tags

clean_preview = raw_df.select(
    "ID",
    substring(
        regexp_replace(col("Resume_str"), "<[^>]+>", " "),
        1, 50
    ).alias("Resume_preview"),
    "Category"
).where(
    col("Resume_str").isNotNull() & col("Category").isNotNull()
)

clean_preview.show(5, truncate=True)


# Select only the resume text column and rename it

df = raw_df.select("Resume_str")
df = df.withColumnRenamed("Resume_str", "resume_text")

# Remove missing and duplicate resume
df = df.dropna(subset=["resume_text"])
df = df.dropDuplicates(["resume_text"])

# Convert all text to lowercase
df = df.withColumn("resume_text", lower(col("resume_text")))

# Remove numbers, symbols, and other non-letter characters
df = df.withColumn(
    "resume_text",
    regexp_replace(col("resume_text"), "[^a-zA-Z\\s]", " ")
)

print("Total resumes:", df.count())


# Tokenize the text and remove common stop words
tokenizer_sql = Tokenizer(inputCol="resume_text", outputCol="words")
remover_sql = StopWordsRemover(inputCol="words", outputCol="filtered_words")

temp_df = tokenizer_sql.transform(df)
temp_df = remover_sql.transform(temp_df)

# Break the filtered words into individual rows for SQL anaiysis
sql_words_df = temp_df.select(explode("filtered_words").alias("word"))
sql_words_df.createOrReplaceTempView("resume_words")

# count the most frequent words in the resumes
word_counts = spark.sql("""
    SELECT word, COUNT(*) AS total_count
    FROM resume_words
    WHERE word IS NOT NULL
      AND TRIM(word) != ''
      AND word NOT IN (
          'span','class','id','div','li','itemprop','nbsp','font',
          'state','company','city','name','joblocation',
          'summary','section','jobdates','jobstate','jobtitle',
          'addressregion','addresslocality','current'
      )
    GROUP BY word
    ORDER BY total_count DESC
""")

word_counts.show(10, truncate=False)

# Build the Machine Learning pipeline step by step
tokenizer = Tokenizer(inputCol="resume_text", outputCol="words")
remover = StopWordsRemover(inputCol="words", outputCol="filtered_words")
hashingTF = HashingTF(
    inputCol="filtered_words",
    outputCol="raw_features",
    numFeatures=1000
)
idf = IDF(inputCol="raw_features", outputCol="features")
kmeans = KMeans(
    featuresCol="features",
    predictionCol="prediction",
    seed=1
)

pipeline = Pipeline(stages=[tokenizer, remover, hashingTF, idf, kmeans])


# Try different values for k and maxIter to find the best model
paramGrid = ParamGridBuilder() \
    .addGrid(kmeans.k, [2, 3, 4, 5, 6]) \
    .addGrid(kmeans.maxIter, [20, 40]) \
    .build()

# Use silhouette score to evaluate clustering quality
evaluator = ClusteringEvaluator(
    featuresCol="features",
    predictionCol="prediction",
    metricName="silhouette"
)

# Split the data into training and validation sets
tvs = TrainValidationSplit(
    estimator=pipeline,
    estimatorParamMaps=paramGrid,
    evaluator=evaluator,
    trainRatio=0.8,
    seed=1
)

# Train the model
tvsModel = tvs.fit(df)

# Get the best model and apply it to the dataset
bestModel = tvsModel.bestModel
result = bestModel.transform(df)
best_kmeans = bestModel.stages[-1]

print("Best k:", best_kmeans.getK())
print("Best maxIter:", best_kmeans.getMaxIter())
print("Best validation silhouette score:", max(tvsModel.validationMetrics))


# Show how many resumes are in each cluster
cluster_summary = result.groupBy("prediction").count().orderBy("prediction")
cluster_summary.show()

# Save the cluster summary to CSV file
cluster_summary.coalesce(1) \
    .write.mode("overwrite") \
    .csv("output/cluster_summary", header=True)

# Show sample resumes with their assigned cluster
result.select(
    substring(col("resume_text"), 1, 80).alias("resume_preview"),
    "prediction"
).show(10, truncate=False)


# Plot the validation scores for each parameter combination
scores = tvsModel.validationMetrics
labels = []

for params in paramGrid:
    labels.append(f"k={params[kmeans.k]}, iter={params[kmeans.maxIter]}")

plt.figure(figsize=(10, 5))
plt.plot(range(len(scores)), scores, marker='o')
plt.xticks(range(len(scores)), labels, rotation=45, ha='right')
plt.xlabel("Parameter combinations")
plt.ylabel("Validation Silhouette Score")
plt.title("TrainValidationSplit Results")
plt.grid(True)
plt.tight_layout()
plt.savefig("C:/Users/Utente/Desktop/train_validation_results.png")
print("Train-validation plot saved.")


# Plot silhouette scores for the different k values
k_values = [2, 3, 4, 5, 6]
silhouette_scores = [0.8419, 0.8329, 0.8307, 0.8329, 0.4542]

plt.figure(figsize=(8, 5))
plt.plot(k_values, silhouette_scores, marker='o')
plt.xlabel("Number of Clusters (k)")
plt.ylabel("Silhouette Score")
plt.title("Silhouette Score vs Number of Clusters")
plt.xticks(k_values)
plt.grid(True)
plt.savefig("C:/Users/Utente/Desktop/silhouette_plot_clean.png")
print("Silhouette graph saved.")

# Stop Spark session
spark.stop()