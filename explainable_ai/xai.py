
import joblib
import numpy as np
import pandas as pd
import shap

import config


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

        self.class_names = list(
            self.label_encoder.classes_
        )

        self.n_classes = len(self.class_names)

        # ============================================
        # LOAD FEATURE COLUMNS
        # ============================================

        self.feature_names = joblib.load(
            config.FEATURE_COLUMNS_PATH
        )

        # ============================================
        # VALIDATE MODEL CONFIGURATION
        # ============================================

        if len(self.feature_names) != 26:
            raise ValueError(
                f"Expected 26 features, found "
                f"{len(self.feature_names)}."
            )

        if list(self.model.classes_) != list(
            range(self.n_classes)
        ):
            raise ValueError(
                "Model class indices do not match "
                "the label encoder."
            )

        # ============================================
        # SHAP EXPLAINER
        # ============================================

        self.explainer = shap.TreeExplainer(
            self.model
        )

        print("[XAI] Model loaded successfully.")
        print("[XAI] Supported classes:", self.class_names)

    # ============================================
    # EXPLAIN
    # ============================================

    def explain(self, features, prediction=None):

        # ============================================
        # VALIDATE INPUT FEATURES
        # ============================================

        if len(features) != len(self.feature_names):
            raise ValueError(
                f"Expected {len(self.feature_names)} "
                f"features, received {len(features)}."
            )

        X = pd.DataFrame(
            [features],
            columns=self.feature_names
        )

        if not np.isfinite(
            X.to_numpy(dtype=float)
        ).all():
            raise ValueError(
                "Input features contain invalid values."
            )

        # ============================================
        # DETERMINE PREDICTED CLASS
        # ============================================

        if prediction is None:

            probabilities = self.model.predict_proba(X)[0]

            class_index = int(
                np.argmax(probabilities)
            )

            predicted_label = self.class_names[
                class_index
            ]

        else:

            predicted_label = str(prediction)

            if predicted_label not in self.class_names:
                raise ValueError(
                    f"Unknown prediction class: "
                    f"{predicted_label}. "
                    f"Supported classes: {self.class_names}"
                )

            class_index = self.class_names.index(
                predicted_label
            )

        # ============================================
        # CALCULATE SHAP VALUES
        # ============================================

        shap_values = self.explainer.shap_values(X)

        # ============================================
        # HANDLE SHAP OUTPUT FORMAT
        # ============================================

        if isinstance(shap_values, list):

            if class_index >= len(shap_values):
                raise ValueError(
                    "SHAP output does not contain "
                    "the requested class."
                )

            values = np.asarray(
                shap_values[class_index]
            )[0]

        else:

            shap_values = np.asarray(shap_values)

            if shap_values.ndim == 3:

                if shap_values.shape != (
                    1,
                    len(self.feature_names),
                    self.n_classes
                ):
                    raise ValueError(
                        f"Unexpected SHAP shape: "
                        f"{shap_values.shape}"
                    )

                values = shap_values[
                    0, :, class_index
                ]

            elif shap_values.ndim == 2:

                if self.n_classes != 1:
                    raise ValueError(
                        "Unexpected single-output SHAP "
                        "values for multiclass model."
                    )

                values = shap_values[0]

            else:

                raise ValueError(
                    f"Unsupported SHAP output shape: "
                    f"{shap_values.shape}"
                )

        values = np.asarray(values).flatten()

        if len(values) != len(self.feature_names):
            raise ValueError(
                "SHAP contribution count does not "
                "match feature count."
            )

        if not np.isfinite(values).all():
            raise ValueError(
                "SHAP returned invalid contributions."
            )

        # ============================================
        # CREATE CONTRIBUTION LIST
        # ============================================

        contributions = []

        for feature, value in zip(
            self.feature_names,
            values
        ):

            if value > 0:
                direction = "supports prediction"
            elif value < 0:
                direction = "opposes prediction"
            else:
                direction = "no contribution"

            contributions.append({
                "feature": str(feature),
                "shap_value": float(value),
                "direction": direction
            })

        # ============================================
        # SORT BY ABSOLUTE CONTRIBUTION
        # ============================================

        contributions.sort(
            key=lambda item: abs(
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

        print("Prediction :", predicted_label)
        print("Class index:", class_index)

        print("\nTop contributing features:")

        for item in contributions[:5]:

            print(
                f'{item["feature"]} : '
                f'{item["shap_value"]:.4f} '
                f'({item["direction"]})'
            )

        print("====================================")

        # ============================================
        # RETURN RESULT
        # ============================================

        return {
            "prediction": predicted_label,
            "class_index": class_index,
            "contributions": contributions
        }
