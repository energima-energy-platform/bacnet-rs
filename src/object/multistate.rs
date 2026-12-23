//! Multi-state Object Types Implementation
//!
//! This module implements the Multi-state Input, Multi-state Output, and Multi-state Value
//! object types as defined in ASHRAE 135. These objects represent multi-position values.

use crate::object::{
    common_get, common_set, effective_priority,
    event_state::EventState,
    expect_string,
    intrinsic::{
        intrinsic_get, intrinsic_property_list, intrinsic_set, AlarmEvaluation, AlarmTrigger,
        IntrinsicReporting,
    },
    override_permits_write,
    reliability::Reliability,
    relinquished, write_priority_slot, BacnetObject, CommonView, CommonWritable, CommonWrite,
    LocalOverride, ObjectError, ObjectIdentifier, ObjectType, OptionalProperties,
    PropertyIdentifier, PropertyValue, Result,
};

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec, vec::Vec};

fn commandable_unsigned(value: PropertyValue) -> Result<Option<u32>> {
    match value {
        PropertyValue::Unsigned(value) => value
            .try_into()
            .map(Some)
            .map_err(|_| ObjectError::InvalidPropertyType),
        PropertyValue::Null => Ok(None),
        _ => Err(ObjectError::InvalidPropertyType),
    }
}

/// The fields every multi-state object shares, borrowed for a property read.
struct MultistateView<'a> {
    identifier: ObjectIdentifier,
    object_type: ObjectType,
    object_name: &'a str,
    description: &'a str,
    present_value: u32,
    overridden: bool,
    event_state: EventState,
    reliability: Reliability,
    out_of_service: bool,
    number_of_states: u32,
    state_text: &'a [String],
    alarm_values: &'a [u32],
    alarm: Option<&'a IntrinsicReporting>,
    optional: OptionalProperties,
}

/// Read a property common to every multi-state object type.
///
/// Returns `None` for properties belonging to a single type (priority array,
/// relinquish default, device type) so callers fall through to their own arms.
fn shared_get(
    view: MultistateView<'_>,
    property: PropertyIdentifier,
) -> Option<Result<PropertyValue>> {
    if let Some(result) = common_get(
        &CommonView {
            identifier: view.identifier,
            object_type: view.object_type,
            object_name: view.object_name,
            description: view.description,
            event_state: view.event_state,
            reliability: view.reliability,
            out_of_service: view.out_of_service,
            overridden: view.overridden,
            optional: view.optional,
        },
        property,
    ) {
        return Some(result);
    }

    let value = match property {
        PropertyIdentifier::PresentValue => PropertyValue::Unsigned(view.present_value.into()),
        PropertyIdentifier::NumberOfStates => PropertyValue::Unsigned(view.number_of_states.into()),
        PropertyIdentifier::StateText => PropertyValue::Array(
            view.state_text
                .iter()
                .cloned()
                .map(PropertyValue::CharacterString)
                .collect(),
        ),
        // Alarm_Values only exists once intrinsic reporting is configured.
        PropertyIdentifier::AlarmValues if view.alarm.is_some() => PropertyValue::List(
            view.alarm_values
                .iter()
                .map(|&state| PropertyValue::Unsigned(state.into()))
                .collect(),
        ),
        _ => return view.alarm.and_then(|alarm| intrinsic_get(alarm, property)),
    };

    Some(Ok(value))
}

/// The writable fields shared by every multi-state object type.
struct MultistateWritable<'a> {
    object_name: &'a mut String,
    description: &'a mut String,
    out_of_service: &'a mut bool,
    reliability: &'a mut Reliability,
    number_of_states: &'a mut u32,
    state_text: &'a mut Vec<String>,
    /// The highest state in use, which the object cannot do without.
    highest_state: u32,
    alarm_values: &'a mut Vec<u32>,
    alarm: Option<&'a mut IntrinsicReporting>,
    optional: OptionalProperties,
}

/// More states than any device has, so a write cannot ask for all the memory.
const MOST_STATES: u32 = 65_535;

/// Whether an object using `highest` can have `count` states.
fn states_allowed(count: u32, highest: u32) -> Result<()> {
    if count > MOST_STATES {
        return Err(ObjectError::NoSpaceToWriteProperty);
    }
    if count < highest.max(1) {
        return Err(ObjectError::InvalidValue(format!(
            "state {highest} is in use, so there cannot be {count}"
        )));
    }
    Ok(())
}

/// Write a property common to every multi-state object type. `None` means the
/// property is not one this helper owns.
fn shared_set(
    fields: MultistateWritable<'_>,
    property: PropertyIdentifier,
    value: PropertyValue,
) -> Option<Result<()>> {
    let MultistateWritable {
        object_name,
        description,
        out_of_service,
        reliability,
        number_of_states,
        state_text,
        highest_state,
        alarm_values,
        alarm,
        optional,
    } = fields;

    let value = match common_set(
        CommonWritable {
            object_name,
            description,
            reliability,
            out_of_service,
            optional,
        },
        property,
        value,
    ) {
        CommonWrite::Handled(result) => return Some(result),
        CommonWrite::Unclaimed(value) => value,
    };

    let result = match property {
        // The two change size together, as 135 has it.
        PropertyIdentifier::NumberOfStates => match value {
            PropertyValue::Unsigned(count) => {
                let count = u32::try_from(count).unwrap_or(u32::MAX);
                states_allowed(count, highest_state).map(|()| {
                    *number_of_states = count;
                    let named = state_text.len() as u32;
                    state_text.truncate(count as usize);
                    state_text.extend((named + 1..=count).map(|state| format!("State {state}")));
                })
            }
            _ => Err(ObjectError::InvalidPropertyType),
        },
        PropertyIdentifier::StateText => match value {
            PropertyValue::Array(texts) | PropertyValue::List(texts) => texts
                .into_iter()
                .map(expect_string)
                .collect::<Result<Vec<String>>>()
                .and_then(|texts| {
                    let count = u32::try_from(texts.len()).unwrap_or(u32::MAX);
                    states_allowed(count, highest_state)?;
                    *number_of_states = count;
                    *state_text = texts;
                    Ok(())
                }),
            _ => Err(ObjectError::InvalidPropertyType),
        },
        PropertyIdentifier::AlarmValues if alarm.is_some() => match value {
            PropertyValue::List(states) | PropertyValue::Array(states) => states
                .into_iter()
                .map(|state| match state {
                    PropertyValue::Unsigned(state) => {
                        u32::try_from(state).map_err(|_| ObjectError::InvalidPropertyType)
                    }
                    _ => Err(ObjectError::InvalidPropertyType),
                })
                .collect::<Result<Vec<u32>>>()
                .map(|states| *alarm_values = states),
            _ => Err(ObjectError::InvalidPropertyType),
        },
        _ => return alarm.and_then(|alarm| intrinsic_set(alarm, property, value)),
    };

    Some(result)
}

/// Properties every multi-state object exposes, plus the alarm properties when
/// intrinsic reporting is configured.
fn shared_property_list(
    alarm: Option<&IntrinsicReporting>,
    optional: OptionalProperties,
) -> Vec<PropertyIdentifier> {
    let mut properties = vec![
        PropertyIdentifier::ObjectIdentifier,
        PropertyIdentifier::ObjectName,
        PropertyIdentifier::ObjectType,
        PropertyIdentifier::PresentValue,
        PropertyIdentifier::Description,
        PropertyIdentifier::StatusFlags,
        PropertyIdentifier::EventState,
        PropertyIdentifier::Reliability,
        PropertyIdentifier::OutOfService,
        PropertyIdentifier::NumberOfStates,
        PropertyIdentifier::StateText,
    ];

    if alarm.is_some() {
        properties.push(PropertyIdentifier::AlarmValues);
        properties.extend(intrinsic_property_list());
    }

    optional.retain(&mut properties);
    properties
}

/// Whether a shared property accepts writes.
fn shared_writable(
    property: PropertyIdentifier,
    alarm_configured: bool,
    optional: OptionalProperties,
) -> bool {
    if !optional.has(property) {
        return false;
    }
    match property {
        PropertyIdentifier::ObjectName
        | PropertyIdentifier::Description
        | PropertyIdentifier::OutOfService
        | PropertyIdentifier::Reliability
        | PropertyIdentifier::NumberOfStates
        | PropertyIdentifier::StateText => true,
        PropertyIdentifier::AlarmValues
        | PropertyIdentifier::NotificationClass
        | PropertyIdentifier::TimeDelay
        | PropertyIdentifier::TimeDelayNormal
        | PropertyIdentifier::EventEnable
        | PropertyIdentifier::NotifyType
        | PropertyIdentifier::EventDetectionEnable => alarm_configured,
        _ => false,
    }
}

/// Run CHANGE_OF_STATE for a multi-state object.
///
/// The object is off-normal while Present_Value is one of Alarm_Values. An
/// unreliable object goes to fault instead: every intrinsic-reporting object
/// carries Reliability, and a fault takes precedence over the primary algorithm.
fn evaluate_multistate(
    present_value: u32,
    alarm_values: &[u32],
    reliability: Reliability,
    alarm: Option<&IntrinsicReporting>,
) -> Option<AlarmEvaluation> {
    let alarm = alarm?;
    if !alarm.event_detection_enable {
        return None;
    }

    if reliability != Reliability::NoFaultDetected {
        return Some(AlarmEvaluation {
            desired_state: EventState::Fault,
            trigger: AlarmTrigger::ReliabilityChange { reliability },
        });
    }

    let desired_state = if alarm_values.contains(&present_value) {
        EventState::Offnormal
    } else {
        EventState::Normal
    };

    Some(AlarmEvaluation {
        desired_state,
        trigger: AlarmTrigger::MultistateChange {
            new_state: present_value,
        },
    })
}

/// The intrinsic reporting trait methods shared by all multi-state object types.
macro_rules! multistate_intrinsic_methods {
    () => {
        fn intrinsic(&self) -> Option<&IntrinsicReporting> {
            self.alarm.as_ref()
        }

        fn intrinsic_mut(&mut self) -> Option<&mut IntrinsicReporting> {
            self.alarm.as_mut()
        }

        fn evaluate_alarm(&self) -> Option<AlarmEvaluation> {
            evaluate_multistate(
                self.effective_present_value(),
                &self.alarm_values,
                self.reliability,
                self.alarm.as_ref(),
            )
        }

        fn apply_event_state(&mut self, state: EventState) {
            self.event_state = state;
        }

        fn is_out_of_service(&self) -> bool {
            self.out_of_service
        }
    };
}

/// Multi-state Input object
#[derive(Debug, Clone)]
pub struct MultiStateInput {
    /// Object identifier
    pub identifier: ObjectIdentifier,
    /// Object name
    pub object_name: String,
    /// Present value (state 1..N)
    pub present_value: u32,
    /// Description
    pub description: String,
    /// Device type
    pub device_type: String,
    /// Whether an operator has overridden the point. The other Status_Flags
    /// bits are derived from Event_State, Reliability and Out_Of_Service.
    pub overridden: bool,
    /// Event state
    pub event_state: EventState,
    /// Reliability
    pub reliability: Reliability,
    /// Out of service
    pub out_of_service: bool,
    /// Number of states
    pub number_of_states: u32,
    /// State text array
    pub state_text: Vec<String>,
    /// States that put the object into an off-normal event state.
    pub alarm_values: Vec<u32>,
    /// Intrinsic reporting state; `None` when event detection is not configured.
    pub alarm: Option<IntrinsicReporting>,
    /// Which optional properties the object has.
    pub optional: OptionalProperties,
    /// A local mechanism holding Present_Value, when one is.
    pub local_override: Option<LocalOverride<u32>>,
}

/// Multi-state Output object
#[derive(Debug, Clone)]
pub struct MultiStateOutput {
    /// Object identifier
    pub identifier: ObjectIdentifier,
    /// Object name
    pub object_name: String,
    /// Present value (state 1..N)
    pub present_value: u32,
    /// Description
    pub description: String,
    /// Device type
    pub device_type: String,
    /// Whether an operator has overridden the point. The other Status_Flags
    /// bits are derived from Event_State, Reliability and Out_Of_Service.
    pub overridden: bool,
    /// Event state
    pub event_state: EventState,
    /// Reliability
    pub reliability: Reliability,
    /// Out of service
    pub out_of_service: bool,
    /// Number of states
    pub number_of_states: u32,
    /// State text array
    pub state_text: Vec<String>,
    /// Priority array (16 levels)
    pub priority_array: [Option<u32>; 16],
    /// Relinquish default
    pub relinquish_default: u32,
    /// States that put the object into an off-normal event state.
    pub alarm_values: Vec<u32>,
    /// Intrinsic reporting state; `None` when event detection is not configured.
    pub alarm: Option<IntrinsicReporting>,
    /// Which optional properties the object has.
    pub optional: OptionalProperties,
    /// A local mechanism holding Present_Value, when one is.
    pub local_override: Option<LocalOverride<u32>>,
}

/// Multi-state Value object
#[derive(Debug, Clone)]
pub struct MultiStateValue {
    /// Object identifier
    pub identifier: ObjectIdentifier,
    /// Object name
    pub object_name: String,
    /// Present value (state 1..N)
    pub present_value: u32,
    /// Description
    pub description: String,
    /// Whether an operator has overridden the point. The other Status_Flags
    /// bits are derived from Event_State, Reliability and Out_Of_Service.
    pub overridden: bool,
    /// Event state
    pub event_state: EventState,
    /// Reliability
    pub reliability: Reliability,
    /// Out of service
    pub out_of_service: bool,
    /// Number of states
    pub number_of_states: u32,
    /// State text array
    pub state_text: Vec<String>,
    /// Whether Present_Value is commanded through a priority array, or
    /// written straight through.
    pub commandable: bool,
    /// Priority array (16 levels)
    pub priority_array: [Option<u32>; 16],
    /// Relinquish default
    pub relinquish_default: u32,
    /// States that put the object into an off-normal event state.
    pub alarm_values: Vec<u32>,
    /// Intrinsic reporting state; `None` when event detection is not configured.
    pub alarm: Option<IntrinsicReporting>,
    /// Which optional properties the object has.
    pub optional: OptionalProperties,
    /// A local mechanism holding Present_Value, when one is.
    pub local_override: Option<LocalOverride<u32>>,
}

impl MultiStateInput {
    /// Create a new Multi-state Input object
    pub fn new(instance: u32, object_name: String, number_of_states: u32) -> Self {
        let mut state_text = Vec::with_capacity(number_of_states as usize);
        for i in 1..=number_of_states {
            state_text.push(format!("State {}", i));
        }

        Self {
            identifier: ObjectIdentifier::new(ObjectType::MultiStateInput, instance),
            object_name,
            present_value: 1,
            description: String::new(),
            device_type: String::new(),
            overridden: false,
            event_state: EventState::Normal,
            reliability: Reliability::NoFaultDetected,
            out_of_service: false,
            number_of_states,
            state_text,
            alarm_values: Vec::new(),
            alarm: None,
            optional: OptionalProperties::default(),
            local_override: None,
        }
    }

    /// Enable intrinsic reporting, alarming on `alarm_values` via `notification_class`.
    pub fn with_intrinsic_reporting(
        mut self,
        notification_class: u32,
        alarm_values: Vec<u32>,
    ) -> Self {
        self.alarm_values = alarm_values;
        self.alarm = Some(IntrinsicReporting::new(notification_class));
        self
    }

    /// Set the present value (validates range)
    pub fn set_present_value(&mut self, value: u32) -> Result<()> {
        if value < 1 || value > self.number_of_states {
            return Err(ObjectError::InvalidValue(format!(
                "Value must be between 1 and {}",
                self.number_of_states
            )));
        }
        self.present_value = value;
        Ok(())
    }

    /// Get the current state text
    pub fn get_state_text(&self) -> Option<&str> {
        if self.present_value > 0 && self.present_value <= self.state_text.len() as u32 {
            Some(&self.state_text[(self.present_value - 1) as usize])
        } else {
            None
        }
    }

    /// Set state text for a specific state
    pub fn set_state_text(&mut self, state: u32, text: String) -> Result<()> {
        if state < 1 || state > self.number_of_states {
            return Err(ObjectError::InvalidValue(format!(
                "State must be between 1 and {}",
                self.number_of_states
            )));
        }
        self.state_text[(state - 1) as usize] = text;
        Ok(())
    }

    fn view(&self) -> MultistateView<'_> {
        MultistateView {
            identifier: self.identifier,
            object_type: ObjectType::MultiStateInput,
            object_name: &self.object_name,
            description: &self.description,
            present_value: self.effective_present_value(),
            overridden: self.overridden || self.local_override.is_some(),
            event_state: self.event_state,
            reliability: self.reliability,
            out_of_service: self.out_of_service,
            number_of_states: self.number_of_states,
            state_text: &self.state_text,
            alarm_values: &self.alarm_values,
            alarm: self.alarm.as_ref(),
            optional: self.optional,
        }
    }

    /// What Present_Value reads: the local override while there is one.
    pub fn effective_present_value(&self) -> u32 {
        self.local_override
            .map_or(self.present_value, |local| local.value)
    }
}

impl MultiStateOutput {
    /// Create a new Multi-state Output object
    pub fn new(instance: u32, object_name: String, number_of_states: u32) -> Self {
        let mut state_text = Vec::with_capacity(number_of_states as usize);
        for i in 1..=number_of_states {
            state_text.push(format!("State {}", i));
        }

        Self {
            identifier: ObjectIdentifier::new(ObjectType::MultiStateOutput, instance),
            object_name,
            present_value: 1,
            description: String::new(),
            device_type: String::new(),
            overridden: false,
            event_state: EventState::Normal,
            reliability: Reliability::NoFaultDetected,
            out_of_service: false,
            number_of_states,
            state_text,
            priority_array: [None; 16],
            relinquish_default: 1,
            alarm_values: Vec::new(),
            alarm: None,
            optional: OptionalProperties::default(),
            local_override: None,
        }
    }

    /// Enable intrinsic reporting, alarming on `alarm_values` via `notification_class`.
    pub fn with_intrinsic_reporting(
        mut self,
        notification_class: u32,
        alarm_values: Vec<u32>,
    ) -> Self {
        self.alarm_values = alarm_values;
        self.alarm = Some(IntrinsicReporting::new(notification_class));
        self
    }

    /// Write to priority array at specified priority level (1-16)
    pub fn write_priority(&mut self, priority: u8, value: Option<u32>) -> Result<()> {
        if let Some(val) = value {
            if val < 1 || val > self.number_of_states {
                return Err(ObjectError::InvalidValue(format!(
                    "Value must be between 1 and {}",
                    self.number_of_states
                )));
            }
        }

        self.present_value = write_priority_slot(
            &mut self.priority_array,
            priority,
            value,
            self.relinquish_default,
        )?;
        Ok(())
    }

    /// Get the effective priority level for current present value
    pub fn get_effective_priority(&self) -> Option<u8> {
        effective_priority(&self.priority_array)
    }

    fn view(&self) -> MultistateView<'_> {
        MultistateView {
            identifier: self.identifier,
            object_type: ObjectType::MultiStateOutput,
            object_name: &self.object_name,
            description: &self.description,
            present_value: self.effective_present_value(),
            overridden: self.overridden || self.local_override.is_some(),
            event_state: self.event_state,
            reliability: self.reliability,
            out_of_service: self.out_of_service,
            number_of_states: self.number_of_states,
            state_text: &self.state_text,
            alarm_values: &self.alarm_values,
            alarm: self.alarm.as_ref(),
            optional: self.optional,
        }
    }

    /// What Present_Value reads: the local override while there is one.
    pub fn effective_present_value(&self) -> u32 {
        self.local_override
            .map_or(self.present_value, |local| local.value)
    }
}

impl MultiStateValue {
    /// Create a new Multi-state Value object
    pub fn new(instance: u32, object_name: String, number_of_states: u32) -> Self {
        let mut state_text = Vec::with_capacity(number_of_states as usize);
        for i in 1..=number_of_states {
            state_text.push(format!("State {}", i));
        }

        Self {
            identifier: ObjectIdentifier::new(ObjectType::MultiStateValue, instance),
            object_name,
            present_value: 1,
            description: String::new(),
            overridden: false,
            event_state: EventState::Normal,
            reliability: Reliability::NoFaultDetected,
            out_of_service: false,
            number_of_states,
            state_text,
            commandable: true,
            priority_array: [None; 16],
            relinquish_default: 1,
            alarm_values: Vec::new(),
            alarm: None,
            optional: OptionalProperties::default(),
            local_override: None,
        }
    }

    /// Enable intrinsic reporting, alarming on `alarm_values` via `notification_class`.
    pub fn with_intrinsic_reporting(
        mut self,
        notification_class: u32,
        alarm_values: Vec<u32>,
    ) -> Self {
        self.alarm_values = alarm_values;
        self.alarm = Some(IntrinsicReporting::new(notification_class));
        self
    }

    /// Write to priority array at specified priority level (1-16)
    pub fn write_priority(&mut self, priority: u8, value: Option<u32>) -> Result<()> {
        if let Some(val) = value {
            if val < 1 || val > self.number_of_states {
                return Err(ObjectError::InvalidValue(format!(
                    "Value must be between 1 and {}",
                    self.number_of_states
                )));
            }
        }

        self.present_value = write_priority_slot(
            &mut self.priority_array,
            priority,
            value,
            self.relinquish_default,
        )?;
        Ok(())
    }

    fn view(&self) -> MultistateView<'_> {
        MultistateView {
            identifier: self.identifier,
            object_type: ObjectType::MultiStateValue,
            object_name: &self.object_name,
            description: &self.description,
            present_value: self.effective_present_value(),
            overridden: self.overridden || self.local_override.is_some(),
            event_state: self.event_state,
            reliability: self.reliability,
            out_of_service: self.out_of_service,
            number_of_states: self.number_of_states,
            state_text: &self.state_text,
            alarm_values: &self.alarm_values,
            alarm: self.alarm.as_ref(),
            optional: self.optional,
        }
    }

    /// What Present_Value reads: the local override while there is one.
    pub fn effective_present_value(&self) -> u32 {
        self.local_override
            .map_or(self.present_value, |local| local.value)
    }
}

impl BacnetObject for MultiStateInput {
    fn identifier(&self) -> ObjectIdentifier {
        self.identifier
    }

    fn get_property(&self, property: PropertyIdentifier) -> Result<PropertyValue> {
        if property == PropertyIdentifier::DeviceType {
            return Ok(PropertyValue::CharacterString(self.device_type.clone()));
        }

        shared_get(self.view(), property).unwrap_or(Err(ObjectError::UnknownProperty))
    }

    fn set_property(&mut self, property: PropertyIdentifier, value: PropertyValue) -> Result<()> {
        if property == PropertyIdentifier::PresentValue && self.out_of_service {
            return self.take_reading(value);
        }
        if property == PropertyIdentifier::DeviceType {
            self.device_type = expect_string(value)?;
            return Ok(());
        }
        let highest_state = self.present_value;
        shared_set(
            MultistateWritable {
                object_name: &mut self.object_name,
                description: &mut self.description,
                out_of_service: &mut self.out_of_service,
                reliability: &mut self.reliability,
                number_of_states: &mut self.number_of_states,
                state_text: &mut self.state_text,
                highest_state,
                alarm_values: &mut self.alarm_values,
                alarm: self.alarm.as_mut(),
                optional: self.optional,
            },
            property,
            value,
        )
        .unwrap_or(Err(ObjectError::PropertyNotWritable))
    }

    fn is_property_writable(&self, property: PropertyIdentifier) -> bool {
        (property == PropertyIdentifier::PresentValue && self.out_of_service)
            || property == PropertyIdentifier::DeviceType
            || shared_writable(property, self.alarm.is_some(), self.optional)
    }

    fn property_list(&self) -> Vec<PropertyIdentifier> {
        let mut properties = shared_property_list(self.alarm.as_ref(), self.optional);
        properties.push(PropertyIdentifier::DeviceType);
        properties
    }

    /// An input reflects a sensor, so its Present_Value has no priority array
    /// and is simply what the source last read. States are numbered from 1.
    fn set_sourced_value(&mut self, value: PropertyValue) -> Result<()> {
        // Out of service, Present_Value is decoupled from what it reads.
        if self.out_of_service {
            return Ok(());
        }
        self.take_reading(value)
    }

    multistate_intrinsic_methods!();
}

impl BacnetObject for MultiStateOutput {
    fn identifier(&self) -> ObjectIdentifier {
        self.identifier
    }

    fn get_property(&self, property: PropertyIdentifier) -> Result<PropertyValue> {
        match property {
            PropertyIdentifier::DeviceType => {
                Ok(PropertyValue::CharacterString(self.device_type.clone()))
            }
            PropertyIdentifier::PriorityArray => Ok(PropertyValue::Array(
                self.priority_array
                    .iter()
                    .map(|&slot| match slot {
                        Some(state) => PropertyValue::Unsigned(state.into()),
                        None => PropertyValue::Null,
                    })
                    .collect(),
            )),
            PropertyIdentifier::RelinquishDefault => {
                Ok(PropertyValue::Unsigned(self.relinquish_default.into()))
            }
            _ => shared_get(self.view(), property).unwrap_or(Err(ObjectError::UnknownProperty)),
        }
    }

    fn set_property(&mut self, property: PropertyIdentifier, value: PropertyValue) -> Result<()> {
        if property == PropertyIdentifier::PresentValue {
            return self.set_property_with_priority(property, value, None);
        }
        if property == PropertyIdentifier::DeviceType {
            self.device_type = expect_string(value)?;
            return Ok(());
        }
        if property == PropertyIdentifier::RelinquishDefault {
            let state = commandable_unsigned(value)?.ok_or(ObjectError::InvalidPropertyType)?;
            if !(1..=self.number_of_states).contains(&state) {
                return Err(ObjectError::InvalidValue(format!(
                    "State must be 1-{}",
                    self.number_of_states
                )));
            }
            self.relinquish_default = state;
            self.present_value = relinquished(&self.priority_array, state);
            return Ok(());
        }
        let highest_state = self
            .priority_array
            .iter()
            .flatten()
            .copied()
            .fold(self.present_value.max(self.relinquish_default), u32::max);
        shared_set(
            MultistateWritable {
                object_name: &mut self.object_name,
                description: &mut self.description,
                out_of_service: &mut self.out_of_service,
                reliability: &mut self.reliability,
                number_of_states: &mut self.number_of_states,
                state_text: &mut self.state_text,
                highest_state,
                alarm_values: &mut self.alarm_values,
                alarm: self.alarm.as_mut(),
                optional: self.optional,
            },
            property,
            value,
        )
        .unwrap_or(Err(ObjectError::PropertyNotWritable))
    }

    fn set_property_with_priority(
        &mut self,
        property: PropertyIdentifier,
        value: PropertyValue,
        priority: Option<u8>,
    ) -> Result<()> {
        if property != PropertyIdentifier::PresentValue {
            return self.set_property(property, value);
        }
        override_permits_write(&self.local_override)?;

        self.write_priority(priority.unwrap_or(16), commandable_unsigned(value)?)
    }

    fn is_property_writable(&self, property: PropertyIdentifier) -> bool {
        matches!(
            property,
            PropertyIdentifier::PresentValue
                | PropertyIdentifier::DeviceType
                | PropertyIdentifier::RelinquishDefault
        ) || shared_writable(property, self.alarm.is_some(), self.optional)
    }

    fn property_list(&self) -> Vec<PropertyIdentifier> {
        let mut properties = shared_property_list(self.alarm.as_ref(), self.optional);
        properties.extend([
            PropertyIdentifier::DeviceType,
            PropertyIdentifier::PriorityArray,
            PropertyIdentifier::RelinquishDefault,
        ]);
        properties
    }

    multistate_intrinsic_methods!();
}

impl BacnetObject for MultiStateValue {
    fn identifier(&self) -> ObjectIdentifier {
        self.identifier
    }

    fn get_property(&self, property: PropertyIdentifier) -> Result<PropertyValue> {
        match property {
            PropertyIdentifier::PriorityArray if self.commandable => Ok(PropertyValue::Array(
                self.priority_array
                    .iter()
                    .map(|&slot| match slot {
                        Some(state) => PropertyValue::Unsigned(state.into()),
                        None => PropertyValue::Null,
                    })
                    .collect(),
            )),
            PropertyIdentifier::RelinquishDefault if self.commandable => {
                Ok(PropertyValue::Unsigned(self.relinquish_default.into()))
            }
            _ => shared_get(self.view(), property).unwrap_or(Err(ObjectError::UnknownProperty)),
        }
    }

    fn set_property(&mut self, property: PropertyIdentifier, value: PropertyValue) -> Result<()> {
        if property == PropertyIdentifier::PresentValue {
            return self.set_property_with_priority(property, value, None);
        }
        if property == PropertyIdentifier::RelinquishDefault && self.commandable {
            let state = commandable_unsigned(value)?.ok_or(ObjectError::InvalidPropertyType)?;
            if !(1..=self.number_of_states).contains(&state) {
                return Err(ObjectError::InvalidValue(format!(
                    "State must be 1-{}",
                    self.number_of_states
                )));
            }
            self.relinquish_default = state;
            self.present_value = relinquished(&self.priority_array, state);
            return Ok(());
        }
        let highest_state = self
            .priority_array
            .iter()
            .flatten()
            .copied()
            .fold(self.present_value.max(self.relinquish_default), u32::max);
        shared_set(
            MultistateWritable {
                object_name: &mut self.object_name,
                description: &mut self.description,
                out_of_service: &mut self.out_of_service,
                reliability: &mut self.reliability,
                number_of_states: &mut self.number_of_states,
                state_text: &mut self.state_text,
                highest_state,
                alarm_values: &mut self.alarm_values,
                alarm: self.alarm.as_mut(),
                optional: self.optional,
            },
            property,
            value,
        )
        .unwrap_or(Err(ObjectError::PropertyNotWritable))
    }

    fn set_property_with_priority(
        &mut self,
        property: PropertyIdentifier,
        value: PropertyValue,
        priority: Option<u8>,
    ) -> Result<()> {
        if property != PropertyIdentifier::PresentValue {
            return self.set_property(property, value);
        }
        override_permits_write(&self.local_override)?;

        // Not commandable: the value is simply written, and a priority has
        // nothing to act on. Nor is there anything to relinquish to.
        if !self.commandable {
            let state = commandable_unsigned(value)?.ok_or(ObjectError::InvalidPropertyType)?;
            if !(1..=self.number_of_states).contains(&state) {
                return Err(ObjectError::InvalidValue(format!(
                    "State must be 1-{}",
                    self.number_of_states
                )));
            }
            self.present_value = state;
            return Ok(());
        }
        self.write_priority(priority.unwrap_or(16), commandable_unsigned(value)?)
    }

    fn is_property_writable(&self, property: PropertyIdentifier) -> bool {
        property == PropertyIdentifier::PresentValue
            || property == PropertyIdentifier::RelinquishDefault && self.commandable
            || shared_writable(property, self.alarm.is_some(), self.optional)
    }

    fn property_list(&self) -> Vec<PropertyIdentifier> {
        let mut properties = shared_property_list(self.alarm.as_ref(), self.optional);
        if self.commandable {
            properties.extend([
                PropertyIdentifier::PriorityArray,
                PropertyIdentifier::RelinquishDefault,
            ]);
        }
        properties
    }

    multistate_intrinsic_methods!();
}

impl MultiStateInput {
    /// Set Present_Value to a reading, from its sensor or from a client while
    /// out of service.
    fn take_reading(&mut self, value: PropertyValue) -> Result<()> {
        let PropertyValue::Unsigned(state) = value else {
            return Err(ObjectError::InvalidPropertyType);
        };
        let state = u32::try_from(state).map_err(|_| ObjectError::InvalidPropertyType)?;
        if !(1..=self.number_of_states).contains(&state) {
            return Err(ObjectError::InvalidValue(format!(
                "State must be 1-{}",
                self.number_of_states
            )));
        }
        self.present_value = state;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_multistate_input_creation() {
        let msi = MultiStateInput::new(1, "Mode Selector".to_string(), 5);
        assert_eq!(msi.identifier.instance, 1);
        assert_eq!(msi.object_name, "Mode Selector");
        assert_eq!(msi.number_of_states, 5);
        assert_eq!(msi.present_value, 1);
        assert_eq!(msi.state_text.len(), 5);
    }

    #[test]
    fn test_multistate_state_text() {
        let mut msi = MultiStateInput::new(1, "Mode".to_string(), 3);

        // Set custom state text
        msi.set_state_text(1, "OFF".to_string()).unwrap();
        msi.set_state_text(2, "AUTO".to_string()).unwrap();
        msi.set_state_text(3, "MANUAL".to_string()).unwrap();

        assert_eq!(msi.get_state_text(), Some("OFF"));

        msi.set_present_value(2).unwrap();
        assert_eq!(msi.get_state_text(), Some("AUTO"));

        // Test invalid state
        assert!(msi.set_present_value(4).is_err());
    }

    #[test]
    fn test_multistate_output_priority() {
        let mut mso = MultiStateOutput::new(1, "Sequence Control".to_string(), 4);

        // Write to priority 8
        mso.write_priority(8, Some(3)).unwrap();
        assert_eq!(mso.present_value, 3);
        assert_eq!(mso.get_effective_priority(), Some(8));

        // Write to higher priority 3
        mso.write_priority(3, Some(2)).unwrap();
        assert_eq!(mso.present_value, 2);
        assert_eq!(mso.get_effective_priority(), Some(3));

        // Test invalid value
        assert!(mso.write_priority(3, Some(5)).is_err());

        // Release priority 3
        mso.write_priority(3, None).unwrap();
        assert_eq!(mso.present_value, 3); // Back to priority 8 value
    }

    #[test]
    fn multistate_property_writes_preserve_priority_and_relinquish() {
        let mut output = MultiStateOutput::new(1, "Sequence Control".to_string(), 4);
        output
            .set_property_with_priority(
                PropertyIdentifier::PresentValue,
                PropertyValue::Unsigned(3),
                Some(2),
            )
            .unwrap();
        assert_eq!(output.priority_array[1], Some(3));
        output
            .set_property_with_priority(
                PropertyIdentifier::PresentValue,
                PropertyValue::Null,
                Some(2),
            )
            .unwrap();
        assert_eq!(output.priority_array[1], None);

        let mut value = MultiStateValue::new(2, "Operating Mode".to_string(), 4);
        value
            .set_property_with_priority(
                PropertyIdentifier::PresentValue,
                PropertyValue::Unsigned(4),
                Some(5),
            )
            .unwrap();
        assert_eq!(value.priority_array[4], Some(4));
        value
            .set_property_with_priority(
                PropertyIdentifier::PresentValue,
                PropertyValue::Null,
                Some(5),
            )
            .unwrap();
        assert_eq!(value.priority_array[4], None);
    }

    #[test]
    fn test_multistate_properties() {
        let mut msv = MultiStateValue::new(1, "Operating Mode".to_string(), 4);

        // Test property access
        let name = msv.get_property(PropertyIdentifier::ObjectName).unwrap();
        if let PropertyValue::CharacterString(n) = name {
            assert_eq!(n, "Operating Mode");
        } else {
            panic!("Expected CharacterString");
        }

        // Test property modification
        msv.set_property(PropertyIdentifier::PresentValue, PropertyValue::Unsigned(3))
            .unwrap();
        assert_eq!(msv.present_value, 3);
    }

    #[test]
    fn a_source_drives_an_input_and_its_state_is_range_checked() {
        let mut input = MultiStateInput::new(1, "Mode".to_string(), 4);

        input.set_sourced_value(PropertyValue::Unsigned(3)).unwrap();
        assert_eq!(input.present_value, 3);

        for out_of_range in [0, 5] {
            assert!(
                matches!(
                    input.set_sourced_value(PropertyValue::Unsigned(out_of_range)),
                    Err(ObjectError::InvalidValue(_))
                ),
                "state {out_of_range} is outside 1-4"
            );
        }
        assert_eq!(input.present_value, 3, "a rejected state changes nothing");
    }

    #[test]
    fn a_multistate_value_that_is_not_commandable_checks_its_states() {
        let mut value = MultiStateValue::new(1, "Mode".to_string(), 3);
        value.commandable = false;

        assert!(!value
            .property_list()
            .contains(&PropertyIdentifier::PriorityArray));
        value
            .set_property(PropertyIdentifier::PresentValue, PropertyValue::Unsigned(3))
            .unwrap();
        assert_eq!(value.present_value, 3);
        assert!(value
            .set_property(PropertyIdentifier::PresentValue, PropertyValue::Unsigned(4))
            .is_err());
    }

    #[test]
    fn an_absent_description_cannot_be_written_either() {
        let mut value = MultiStateValue::new(1, "Mode".to_string(), 3);
        value.optional.description = false;

        assert!(matches!(
            value.set_property(
                PropertyIdentifier::Description,
                PropertyValue::CharacterString("Hello".to_string())
            ),
            Err(ObjectError::UnknownProperty)
        ));
        assert!(!value.is_property_writable(PropertyIdentifier::Description));
    }

    #[test]
    fn an_input_out_of_service_takes_writes_and_ignores_its_sensor() {
        let mut input = MultiStateInput::new(1, "Mode".to_string(), 3);
        assert!(input
            .set_property(PropertyIdentifier::PresentValue, PropertyValue::Unsigned(3))
            .is_err());

        input
            .set_property(
                PropertyIdentifier::OutOfService,
                PropertyValue::Boolean(true),
            )
            .unwrap();
        input
            .set_property(PropertyIdentifier::PresentValue, PropertyValue::Unsigned(3))
            .unwrap();
        input.set_sourced_value(PropertyValue::Unsigned(1)).unwrap();
        assert_eq!(
            input
                .get_property(PropertyIdentifier::PresentValue)
                .unwrap(),
            PropertyValue::Unsigned(3)
        );
    }
}
