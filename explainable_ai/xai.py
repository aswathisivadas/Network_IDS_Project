import joblib

import config
import pandas as pd
import shap


class ExplainableAI:

    def __init__(self):

        # ============================================
        # LOAD MODEL
        # ============================================

        self.model = joblib.load(
            config.MODEL_PATH
        )

        # ============================================
        # LOAD LABEL ENCODER
        # ============================================

        self.label_encoder = joblib.load(
            config.LABEL_ENCODER_PATH
        )

        # ============================================
        # LOAD FEATURE COLUMNS
        # ============================================

        self.feature_names = joblib.load(
            config.FEATURE_COLUMNS_PATH
        )

        # ============================================
        # SHAP EXPLAINER
        # ============================================

        self.explainer = shap.TreeExplainer(
            self.model
        )

    # ============================================
    # EXPLAIN
    # ============================================

    def explain(
        self,
        features,
        prediction=None
    ):

        # ============================================
        # CREATE DATAFRAME
        # ============================================

        X = pd.DataFrame(
            [features],
            columns=self.feature_names
        )

        # ============================================
        # DETERMINE CLASS
        # ============================================

        if prediction is not None:

            predicted_label = str(
                prediction
            )

            try:

                class_index = list(
                    self.label_encoder.classes_
                ).index(
                    predicted_label
                )

            except ValueError:

                # Behavioural predictions such as
                # Port Scan may not exist in the
                # LightGBM label encoder.
                #
                # In that case use the model's
                # predicted class for SHAP calculation.

                model_prediction = (
                    self.model.predict(X)[0]
                )

                class_index = int(
                    model_prediction
                )

        else:

            model_prediction = (
                self.model.predict(X)[0]
            )

            class_index = int(
                model_prediction
            )

            predicted_label = (
                self.label_encoder.inverse_transform(
                    [class_index]
                )[0]
            )

        # ============================================
        # CALCULATE SHAP VALUES
        # ============================================

        shap_values = (
            self.explainer.shap_values(X)
        )

        # ============================================
        # HANDLE SHAP OUTPUT FORMAT
        # ============================================

        if isinstance(
            shap_values,
            list
        ):

            values = (
                shap_values[class_index][0]
            )

        elif len(
            getattr(
                shap_values,
                "shape",
                []
            )
        ) == 3:

            values = (
                shap_values[
                    0,
                    :,
                    class_index
                ]
            )

        else:

            values = (
                shap_values[0]
            )

        # ============================================
        # CREATE CONTRIBUTION LIST
        # ============================================

        contributions = []

        for feature, value in zip(
            self.feature_names,
            values
        ):

            contributions.append(
                {
                    "feature": str(
                        feature
                    ),
                    "shap_value": float(
                        value
                    )
                }
            )

        # ============================================
        # SORT BY ABSOLUTE CONTRIBUTION
        # ============================================

        contributions.sort(
            key=lambda item:
                abs(
                    item["shap_value"]
                ),
            reverse=True
        )

        # ============================================
        # PRINT XAI RESULT
        # ============================================

        print("\n")
        print("====================================")
        print("          XAI EXPLANATION")
        print("====================================")

        print(
            "Prediction :",
            predicted_label
        )

        print(
            "Top contributing features:"
        )

        for item in contributions[:5]:

            print(
                f'{item["feature"]} : '
                f'{item["shap_value"]:.4f}'
            )

        print(
            "===================================="
        )

        # ============================================
        # RETURN RESULT
        # ============================================

        return {
            "prediction": predicted_label,
            "contributions": contributions
        }